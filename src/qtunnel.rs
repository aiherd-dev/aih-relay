//! The tunnel over QUIC — admission (`docs/quic-tunnel.md`).
//!
//! A herd that dials ALPN `aih-tunnel` instead of `h3` gets this instead of the
//! h3 server: one control frame each way on the first bidirectional stream,
//! then — from phase 3 — a stream per forwarded request. Nothing here pretends
//! to be HTTP, because it is our own protocol on our own ALPN and the herd
//! carries the same four values `/tunnel` reads off a WebSocket handshake.
//!
//! ⚠️ **The blocklist check lives in [`admit`], not in a layer.** Every other
//! entry point is guarded by `guard_and_count`, which runs as axum middleware
//! and therefore not at all on this path — a QUIC tunnel never touches the
//! `Router`. Delete the check and a blocked address dials in over UDP,
//! unrefused and absent from the address log; `a_blocked_address_is_refused_over_quic_tunnel`
//! is what notices. This is the same trap as `h3::dispatch`'s `ConnectInfo`
//! insert, in a second place.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tracing::{info, warn};

use crate::gossip::sha256_hex;
use crate::{AppState, Kind};

/// One JSON object, so 64 KB is already absurd. A cap at all is the point: the
/// length arrives from an unauthenticated peer on a public UDP port, and a
/// dialer that declares 4 GB must not be allowed to ask for it.
const MAX_HELLO: u32 = 64 * 1024;

/// A dialer that opens the stream and then says nothing holds this task, so it
/// does not get to. Generous next to a handshake that is already complete.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// What a herd sends first. The same values `/tunnel` reads off headers:
/// `secret` is the bearer, and the OHTTP id is claimed with a proof signed by
/// the id's own key over that bearer.
#[derive(Debug, Deserialize, Serialize)]
pub struct Hello {
    pub api: u32,
    #[serde(default)]
    pub herd_type: Option<String>,
    pub secret: String,
    #[serde(default)]
    pub ticket: Option<String>,
    #[serde(default)]
    pub ohttp_id: Option<String>,
    #[serde(default)]
    pub proof: Option<String>,
}

/// What the relay answers. `api` is what `x-aih-relay-api` carries on the
/// WebSocket handshake, so the herd's existing compatibility check is unchanged.
#[derive(Debug, Deserialize, Serialize)]
pub struct Welcome {
    pub api: u32,
}

/// A herd that may hold a tunnel, and the id it proved it owns.
#[derive(Debug)]
pub struct Admitted {
    pub scratch: bool,
    pub lease: Option<Arc<std::sync::atomic::AtomicU64>>,
    pub secret: String,
    pub ohttp_id: Option<String>,
}

#[cfg(test)]
impl PartialEq for Admitted {
    fn eq(&self, other: &Self) -> bool {
        self.secret == other.secret
            && self.scratch == other.scratch
            && self.ohttp_id == other.ohttp_id
            && self.lease.is_some() == other.lease.is_some()
    }
}

/// The whole admission decision, as a function of plain values so a test can
/// drive the real thing without standing up a QUIC endpoint — exactly why
/// `h3::dispatch` is a named function.
///
/// The error is the status the WebSocket path would have answered, so the
/// address log reads the same whichever transport the herd dialled.
pub fn admit(state: &AppState, peer: SocketAddr, hello: &Hello) -> Result<Admitted, StatusCode> {
    if state.drain.active() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    if let Some(node) = state.mesh.as_ref().and_then(|m| m.admission.as_ref()) {
        node.own_permission()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    }
    // ⚠️ Not a layer. See the module docs.
    if state
        .blocked
        .lock()
        .unwrap()
        .iter()
        .any(|net| crate::in_net(peer.ip(), *net))
    {
        return Err(StatusCode::FORBIDDEN);
    }
    if hello.secret.len() < 32 {
        return Err(StatusCode::UNAUTHORIZED);
    }
    {
        let tunnels = state.tunnels.lock().unwrap();
        if crate::at_capacity(
            tunnels.len(),
            state.max_tunnels,
            tunnels.contains_key(&hello.secret),
        ) {
            warn!("quic tunnel refused: at --max-tunnels");
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
    }
    // A bad proof costs the id, not the tunnel: the herd is who it says it is,
    // it just may not claim that routing id.
    let ohttp_id = match (&hello.ohttp_id, &hello.proof) {
        (Some(id), Some(proof)) => crate::accept_ohttp_id_raw(id, proof, &hello.secret),
        _ => None,
    };
    let lease = match &state.auth {
        Some(auth) => Some(auth.consume(
            hello.ticket.as_deref().unwrap_or(""),
            &hello.secret,
            hello.ohttp_id.as_deref(),
            hello.proof.as_deref(),
        )?),
        None => None,
    };
    state.stats.report_type(
        &sha256_hex(hello.secret.as_bytes()),
        hello.herd_type.as_deref(),
    );
    Ok(Admitted {
        scratch: hello.herd_type.as_deref() == Some("scratch"),
        lease,
        secret: hello.secret.clone(),
        ohttp_id,
    })
}

/// Read the control frame, decide, answer. `Err` is a reason to log and close
/// on; the peer is told only the status.
async fn handshake(
    state: &AppState,
    conn: &quinn::Connection,
    peer: SocketAddr,
) -> Result<Admitted, String> {
    let (mut send, mut recv) = tokio::time::timeout(HELLO_TIMEOUT, conn.accept_bi())
        .await
        .map_err(|_| "no control stream".to_string())?
        .map_err(|e| format!("control stream: {e}"))?;

    let hello: Hello = tokio::time::timeout(HELLO_TIMEOUT, async {
        let mut len = [0u8; 4];
        recv.read_exact(&mut len).await.map_err(|e| e.to_string())?;
        let len = u32::from_be_bytes(len);
        if len > MAX_HELLO {
            return Err(format!("hello of {len} bytes"));
        }
        let mut buf = vec![0u8; len as usize];
        recv.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
        serde_json::from_slice(&buf).map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "hello timed out".to_string())??;

    let started = std::time::Instant::now();
    let verdict = admit(state, peer, &hello);
    let status = verdict
        .as_ref()
        .map(|_| StatusCode::OK)
        .unwrap_or_else(|e| *e);
    // The record `guard_and_count` writes for a `/tunnel` dial, because nothing
    // else on this path will — **except for a blocked address, which writes
    // nothing.** `guard_and_count` returns 403 before its own `see_ip`, and the
    // address list is only who got in; recording here instead would both break
    // that parity and let a blocked peer grow the map on every dial. 403 comes
    // out of `admit` only from the blocklist, so this test is exact.
    if status != StatusCode::FORBIDDEN {
        state.stats.see_ip(
            peer.ip(),
            Kind::of("GET", "/tunnel"),
            Some(&sha256_hex(hello.secret.as_bytes())),
            0,
            status.as_u16(),
            started.elapsed().as_micros() as u64,
            true,
        );
    }
    let admitted = verdict.map_err(|s| format!("refused {}", s.as_u16()))?;

    let welcome = serde_json::to_vec(&Welcome {
        api: crate::RELAY_API,
    })
    .map_err(|e| format!("welcome: {e}"))?;
    send.write_all(&(welcome.len() as u32).to_be_bytes())
        .await
        .map_err(|e| format!("welcome: {e}"))?;
    send.write_all(&welcome)
        .await
        .map_err(|e| format!("welcome: {e}"))?;
    send.flush().await.map_err(|e| format!("welcome: {e}"))?;
    Ok(admitted)
}

/// One QUIC connection that negotiated `aih-tunnel`: admit it, then hold it as
/// a tunnel until it ends. Registration, mesh gossip and eviction are
/// `hold_tunnel`'s, shared verbatim with the WebSocket path.
pub async fn accept(state: AppState, conn: quinn::Connection, peer: SocketAddr) {
    let admitted = match handshake(&state, &conn, peer).await {
        Ok(a) => a,
        Err(e) => {
            warn!(%peer, %e, "quic tunnel refused");
            conn.close(0u32.into(), e.as_bytes());
            return;
        }
    };
    info!(
        %peer,
        ohttp_id = ?admitted.ohttp_id,
        rtt_ms = conn.rtt().as_millis(),
        mtu = conn.stats().path.current_mtu,
        "quic tunnel admitted"
    );

    let bytes = Arc::new(wsio::Bytes::default());
    let ended = {
        let conn = conn.clone();
        // quinn reports *every* end as an error, a deliberate close included,
        // so the two orderly ones are read as the clean close they are.
        async move {
            let e = conn.closed().await;
            // The relay's half of the same path, so a herd complaining about
            // QUIC can be checked from this side too: losses and congestion
            // against what was sent, and a black hole count, which is what a
            // middlebox eating UDP looks like from in here. All zero on a clean
            // close is a herd that went away; losses climbing is the network.
            let st = conn.stats();
            info!(
                %peer,
                rtt_ms = st.path.rtt.as_millis(),
                sent = st.path.sent_packets,
                lost = st.path.lost_packets,
                congestion = st.path.congestion_events,
                black_holes = st.path.black_holes_detected,
                "quic tunnel ending"
            );
            match e {
                quinn::ConnectionError::LocallyClosed
                | quinn::ConnectionError::ApplicationClosed(_) => None,
                e => Some(e.to_string()),
            }
        }
    };
    crate::hold_tunnel(
        state,
        admitted.secret,
        admitted.ohttp_id,
        crate::Sender::Quic(conn, bytes.clone()),
        "quic",
        bytes,
        ended,
        admitted.lease,
        admitted.scratch,
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(secret: &str) -> Hello {
        Hello {
            api: crate::RELAY_API,
            herd_type: None,
            ticket: None,
            secret: secret.into(),
            ohttp_id: None,
            proof: None,
        }
    }

    #[test]
    fn admitted_type_is_recorded_but_refused_type_is_not() {
        let state = crate::tests::mesh_state("http://a.test");
        let peer = "198.51.100.4:9".parse().unwrap();
        let mut request = hello("short");
        request.herd_type = Some("scratch".into());
        assert!(admit(&state, peer, &request).is_err());
        assert_eq!(state.stats.snapshot().herds_retained, 0);
        request.secret = GOOD.into();
        admit(&state, peer, &request).unwrap();
        assert_eq!(state.stats.snapshot().herds_by_type.scratch, 1);
        request.herd_type = None;
        admit(&state, peer, &request).unwrap();
        assert_eq!(state.stats.snapshot().herds_by_type.scratch, 1);
    }

    const GOOD: &str = "0123456789abcdef0123456789abcdef";

    /// The module docs point here. `admit` is the function the accept loop
    /// calls, and a QUIC tunnel reaches no `Router` and therefore no
    /// `guard_and_count` — so deleting the blocklist check inside it compiles,
    /// serves traffic, and lets a blocked address dial in over UDP.
    #[test]
    fn a_blocked_address_is_refused_over_quic_tunnel() {
        let state = crate::tests::mesh_state("http://a.test");
        *state.blocked.lock().unwrap() = vec![crate::parse_cidr("203.0.113.0/24").unwrap()];

        let blocked: SocketAddr = "203.0.113.9:9".parse().unwrap();
        assert_eq!(
            admit(&state, blocked, &hello(GOOD)),
            Err(StatusCode::FORBIDDEN)
        );

        let anyone: SocketAddr = "198.51.100.4:9".parse().unwrap();
        assert_eq!(
            admit(&state, anyone, &hello(GOOD)),
            Ok(Admitted {
                scratch: false,
                lease: None,
                secret: GOOD.into(),
                ohttp_id: None
            })
        );
        // 403 is the blocklist's and only the blocklist's, which is what lets
        // `handshake` withhold the stats row on exactly that verdict.
        assert_eq!(
            admit(&state, blocked, &hello("tooshort")),
            Err(StatusCode::FORBIDDEN),
            "the blocklist is checked before anything a dialer controls"
        );
    }

    #[test]
    fn a_short_secret_is_unauthorized() {
        let state = crate::tests::mesh_state("http://a.test");
        let peer: SocketAddr = "198.51.100.4:9".parse().unwrap();
        assert_eq!(
            admit(&state, peer, &hello("tooshort")),
            Err(StatusCode::UNAUTHORIZED)
        );
    }

    /// A full relay refuses a newcomer. The reconnect half of the same rule is
    /// `crate::at_capacity`'s own test — seeding a live `Tunnel` needs a real
    /// h2 handshake, and the clause worth pinning is the predicate, which both
    /// transports now share.
    #[test]
    fn a_full_relay_refuses_a_newcomer() {
        let mut state = crate::tests::mesh_state("http://a.test");
        state.max_tunnels = 0;
        let peer: SocketAddr = "198.51.100.4:9".parse().unwrap();
        assert_eq!(
            admit(&state, peer, &hello(GOOD)),
            Err(StatusCode::SERVICE_UNAVAILABLE)
        );
    }

    #[test]
    fn a_draining_relay_refuses_quic_placement() {
        let state = crate::tests::mesh_state("http://a.test");
        state.drain.begin(30);
        assert_eq!(
            admit(&state, "198.51.100.4:9".parse().unwrap(), &hello(GOOD)),
            Err(StatusCode::SERVICE_UNAVAILABLE)
        );
    }

    /// The half a reviewer will assume goes the other way: an id claimed
    /// without a valid proof is *dropped*, and the tunnel is still admitted.
    /// The herd is who its bearer says it is; it simply may not have that
    /// routing id.
    #[test]
    fn an_unproven_ohttp_id_is_dropped_not_refused() {
        let state = crate::tests::mesh_state("http://a.test");
        let peer: SocketAddr = "198.51.100.4:9".parse().unwrap();
        let mut h = hello(GOOD);
        h.ohttp_id = Some("00112233445566778899aabbccddeeff".into());
        h.proof = Some("00".repeat(32));

        let a = admit(&state, peer, &h).unwrap();
        assert_eq!(a.ohttp_id, None, "an unproven id must not be honoured");
        assert_eq!(a.secret, GOOD);
    }
}
