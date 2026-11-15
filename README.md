<p align="center"><img src="assets/aih-relay-icon.png" alt="AIHerd Relay: the shepherd and sheep with a radio headset and connected relay nodes" width="192"></p>

# aih-relay

Standalone public relay for AIHerd. Herds connect outward over WebSocket/HTTP2
or QUIC; the relay forwards encrypted client requests without reading their
contents. Includes authenticated admission, signed swarm discovery, account
bandwidth policy, forwarding fairness, traffic statistics, automatic TLS,
HTTP/3, file-share routing, and optional APNs/FCM push delivery.

## Build and test

Install Rust through rustup and a C compiler. The pinned toolchain is recorded
in `rust-toolchain.toml`; SQLite development libraries are needed to test the
optional authentication service (Debian/Ubuntu: `libsqlite3-dev`).

```sh
cargo build --release --locked -p aih-relay
AIHERD_HERD_TYPE=scratch cargo test --workspace --all-features --locked
./target/release/aih-relay --help
```

The workspace includes the relay and its shared `aih-swarm`, `aih-auth`,
`aih-platform`, `wsio`, and `aih-ohttp` crates. Crypto test fixtures are included
locally; no checkout of the AIHerd application is required.

## Run

```sh
./target/release/aih-relay --listen 127.0.0.1:8787
```

All public herd tunnels require authentication. The default issuer is
`https://auth.aiherd.dev`; select your issuer with `--auth-issuer`.
`--allow-anonymous-loopback` is available only for isolated local development
on a loopback HTTP listener. Mark every test herd with `AIHERD_HERD_TYPE=scratch`
before launch and use private temporary configuration, sockets and credentials.
Scratch herds still require authentication on public relays.

For public TLS, point a domain at the host, make TCP and UDP 443 reachable,
provide a writable state directory, and run:

```sh
aih-relay --listen 0.0.0.0:443 \
  --acme-domain relay.example.com --acme-contact mailto:you@example.com
```

Use `--acme-staging` when testing certificate issuance. Persist
`/var/lib/aih-relay`, which holds the certificate cache, traffic statistics,
and block list by default. See `--help` for overrides.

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
[push delivery](docs/push-server.md), and [swarm tools](docs/swarm.md).
The optional authentication service is documented in [auth/README.md](auth/README.md).
Provider credentials, node keys and cluster keys are supplied by the operator;
no deployment credentials are bundled here.

## License

Licensed under the [MIT License](LICENSE).
