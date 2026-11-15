#!/usr/bin/env bash
# Install the locally built binary; provider secrets and signing keys stay outside Git.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --locked --release -p aih-auth
# Use SQLite's online backup API so a live WAL is included before migrations.
python3 - <<'PY'
import datetime, os, pathlib, sqlite3
state = pathlib.Path.home() / '.local/state/aih-auth'
database = state / 'auth.sqlite3'
if database.exists():
    os.umask(0o077)
    backup = state / ('auth-before-upgrade-' + datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ') + '.sqlite3')
    with sqlite3.connect(database.as_uri() + '?mode=ro', uri=True) as source, sqlite3.connect(backup) as destination:
        source.backup(destination)
        if destination.execute('PRAGMA integrity_check').fetchone() != ('ok',):
            raise RuntimeError('SQLite backup integrity check failed')
    print('Authentication database backed up:', backup)
PY
install -d -m700 "$HOME/.config/aiherd-auth" "$HOME/.local/state/aih-auth"
install -d "$HOME/.local/libexec" "$HOME/.config/systemd/user"
if [[ ! -e "$HOME/.config/aiherd-auth/providers.json" ]]; then
    (umask 077; printf '{}\n' > "$HOME/.config/aiherd-auth/providers.json")
fi
install -m755 "${CARGO_TARGET_DIR:-target}/release/aih-auth" "$HOME/.local/libexec/aih-auth.new"
mv "$HOME/.local/libexec/aih-auth.new" "$HOME/.local/libexec/aih-auth"
install -m644 auth/systemd/aih-auth.service "$HOME/.config/systemd/user/aih-auth.service"
systemctl --user daemon-reload
systemctl --user enable aih-auth.service
systemctl --user restart aih-auth.service
for _ in {1..30}; do
    if curl --fail --silent http://127.0.0.1:8101/healthz; then
        printf '\nAuthentication service is healthy.\n'
        exit 0
    fi
    sleep 1
done
echo 'Authentication service did not become healthy; inspect journalctl --user -u aih-auth.' >&2
exit 1
