# aih-relay

Standalone public relay for NAT’d aih servers. Servers connect outward over
WebSocket/HTTP2 or QUIC; the relay routes client requests to them. Includes
OHTTP routing, relay mesh gossip, traffic statistics, automatic TLS, HTTP/3,
and optional APNs/FCM push delivery.

## Build and test

Install a Rust toolchain and a C compiler (needed by the cryptography dependencies).

```sh
cargo build --release --locked -p aih-relay
cargo test --workspace --all-features --locked
./target/release/aih-relay --help
```

The workspace contains the relay plus its local `wsio` and `aih-ohttp`
libraries. All source and test fixtures needed to build and test are included.

## Run

```sh
./target/release/aih-relay --listen 127.0.0.1:8787
```

For public TLS, point a domain at the host, make TCP 443 reachable, provide a
writable state directory, and run:

```sh
aih-relay --listen 0.0.0.0:443 \
  --acme-domain relay.example.com --acme-contact mailto:you@example.com
```

HTTP/3 also requires UDP on the listening port. Use `--acme-staging` when testing
certificate issuance. Persist `/var/lib/aih-relay`, which holds the certificate
cache, traffic statistics, and block list by default. See `--help` for overrides.

For systemd, install the binary to `/usr/local/bin/aih-relay`, edit the domain
and contact in `dist/aih-relay.service`, and install that unit into
`/etc/systemd/system/`. Then run `systemctl enable --now aih-relay`.
`dist/Caddyfile` provides an alternative with TLS terminated by Caddy.

## Container

```sh
docker build -t aih-relay -f dist/Containerfile .
docker run --rm -p 443:8787/tcp -p 443:8787/udp \
  -v aih-relay-state:/var/lib/aih-relay aih-relay \
  --listen 0.0.0.0:8787 --acme-domain relay.example.com
```

## Protocol and optional services

See [relay protocol](docs/relay-protocol.md), [QUIC tunnels](docs/quic-tunnel.md),
and [push delivery](docs/push-server.md). Protocol documentation includes context
about the separately maintained aih clients. Provider credentials and cluster
keys are supplied by the operator through the documented configuration.

## Snapshot and license

Source snapshot taken on 2026-09-06 from aiherd revision
`b8770b356217e6d51f24b558f7c103d0d22a3d73`, with standalone packaging and naming.
This repository starts with a new history.

Licensed under the [MIT License](LICENSE).
