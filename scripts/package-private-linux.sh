#!/usr/bin/env bash
# Run on a native Linux musl builder with Rust and binutils installed.
set -euo pipefail
cd "$(dirname "$0")/.."
case $(uname -m) in x86_64|aarch64) arch=$(uname -m) ;; *) exit 1 ;; esac
target="$arch-unknown-linux-musl"
if [[ ${1:-} != --package-only ]]; then
  cargo build --locked --release --target "$target" -p aih-relay -p aih-swarm \
    --features aih-swarm/admin --bin aih-relay --bin aih-swarm-admin
fi
out=${CARGO_TARGET_DIR:-target}
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
for name in aih-relay aih-swarm-admin; do
    install -m 755 "$out/$target/release/$name" "$stage/$name"
    strip "$stage/$name"
    headers=$(readelf -l "$stage/$name")
    if [[ $headers == *INTERP* ]]; then echo "$name requires a dynamic loader" >&2; exit 1; fi
done
archive="$out/aih-relay-linux-$arch.tar.gz"
python3 - "$stage" "$archive" <<'PYTHON'
import gzip, pathlib, sys, tarfile

with open(sys.argv[2], "wb") as output, gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=0) as compressed:
    with tarfile.open(fileobj=compressed, mode="w|", format=tarfile.USTAR_FORMAT) as archive:
        for path in sorted(pathlib.Path(sys.argv[1]).iterdir()):
            member = tarfile.TarInfo(path.name)
            member.size = path.stat().st_size
            member.mode = 0o755
            with path.open("rb") as binary:
                archive.addfile(member, binary)
PYTHON
sha256sum "$archive"
