//! Bounded compression for gossip. This reduces wire bytes, not replicated
//! state: directory sharding is a separate scaling step.
use std::io::{Read, Write};

pub const LIMIT: usize = 2 * 1024 * 1024;

pub fn encode(value: &super::GossipMsg, compress: bool) -> Result<(Vec<u8>, bool), String> {
    let raw = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    if raw.len() > LIMIT {
        return Err("gossip exceeds decoded byte limit".into());
    }
    if compress && raw.len() >= 256 {
        let mut writer = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        writer.write_all(&raw).map_err(|e| e.to_string())?;
        let compressed = writer.finish().map_err(|e| e.to_string())?;
        // Pay for the Content-Encoding header too, not just the body.
        if compressed.len() + 26 < raw.len() {
            return Ok((compressed, true));
        }
    }
    Ok((raw, false))
}

pub fn decode(reader: impl Read, encoding: Option<&str>) -> Result<super::GossipMsg, String> {
    let reader: Box<dyn Read + '_> = match encoding {
        None => Box::new(reader),
        Some("gzip") => Box::new(flate2::read::MultiGzDecoder::new(reader)),
        _ => return Err("unsupported gossip content encoding".into()),
    };
    let mut bytes = Vec::new();
    reader
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > LIMIT {
        return Err("gossip exceeds decoded byte limit".into());
    }
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gossip::Cluster;

    #[test]
    fn compressed_delta_preserves_versions_and_tombstones() {
        let mut a = Cluster::new("http://a", "");
        for i in 0..100 {
            a.set(&format!("att/{i}"), Some("1".into()));
        }
        a.set("att/0", None);
        let msg = crate::GossipMsg {
            next_nonce: None,
            pulse_version: None,
            pulses: vec![],
            releases: None,
            digest: Some(a.digest()),
            delta: a.delta_for(&[]),
        };
        let (bytes, gzip) = encode(&msg, true).unwrap();
        assert!(gzip);
        assert!(bytes.len() < serde_json::to_vec(&msg).unwrap().len() / 2);
        let decoded = decode(bytes.as_slice(), Some("gzip")).unwrap();
        let mut b = Cluster::new("http://b", "");
        b.apply(decoded.delta);
        assert!(b.owner_of("att/1").is_some());
        assert!(b.owner_of("att/0").is_none());
    }

    #[test]
    fn rejects_bombs_truncation_and_unknown_encoding() {
        let mut writer = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        writer.write_all(&vec![b' '; LIMIT + 1]).unwrap();
        let bomb = writer.finish().unwrap();
        assert!(bomb.len() < LIMIT);
        assert!(decode(bomb.as_slice(), Some("gzip")).is_err());
        assert!(decode(&bomb[..bomb.len() / 2], Some("gzip")).is_err());
        assert!(decode(b"{}".as_slice(), Some("brotli")).is_err());
    }

    #[test]
    fn small_ack_stays_plain() {
        let (bytes, gzip) = encode(&crate::GossipMsg::default(), true).unwrap();
        assert!(!gzip);
        assert!(decode(bytes.as_slice(), None).unwrap().digest.is_none());
    }
}
