# Signed swarm tools

`aih-swarm` supplies signed discovery, relay admission, durable authority
floors, routing records, health policy and release-artifact verification.
The relay enables its network feature by default.

Build the optional operator tools with:

```sh
cargo build --locked -p aih-swarm --features admin,network --bins
./target/debug/aih-swarm-admin --help
./target/debug/aih-relay-update --help
```

A private swarm uses `aih-relay --swarm /absolute/path/genesis.json` with an
advertised relay URL. Genesis v2 uses a private node signing key, root-signed
node certificate, admission policy and a private durable admission-state
location. Inspect `aih-relay --help` for the current options and validation.
Never reuse production identities in experiments.

The relay updater verifies signed release metadata and artifact hashes before
staging an executable. Its supervisor is Linux-only. Use separate private
state and artifact directories for each node; a release signature is not a
replacement for operator admission or tunnel authentication.
