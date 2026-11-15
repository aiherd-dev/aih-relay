#!/usr/bin/env python3
"""One-hour GitHub App manifest registration; only the expected owner is accepted.

The browser confirms creation at GitHub. The callback exchanges the one-time
code, saves credentials privately, and restarts the auth service. No PAT needed.
"""
import argparse
import html
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request, urlopen

HOST = 'https://auth.aiherd.dev'
TUNNEL = '3dbc5026-d4b8-4b39-94e6-b23216db54f6'


def save(path, value):
    temporary = path.with_name(path.name + '.' + secrets.token_hex(8))
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(value, f, indent=2)
        f.write('\n')
        f.flush()
        os.fsync(f.fileno())
    temporary.replace(path)


def install_credentials(root, data, owner):
    if data.get('owner', {}).get('login', '').casefold() != owner.casefold():
        raise ValueError('Registration used a different GitHub owner')
    if not data.get('client_id') or not data.get('client_secret'):
        raise ValueError('GitHub did not return client credentials')
    path = root / 'providers.json'
    providers = json.loads(path.read_text()) if path.exists() else {}
    if 'github' in providers:
        raise ValueError('GitHub is already configured; refusing overwrite')
    # Preserve GitHub's one-time private key response, without ever displaying it.
    save(root / 'github-app.json', data)
    providers['github'] = {k: data[k] for k in ('client_id', 'client_secret')}
    save(path, providers)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--owner', required=True)
    parser.add_argument('--port', type=int, default=8102)
    args = parser.parse_args()
    if not re.fullmatch(r'[A-Za-z0-9-]{1,39}', args.owner):
        raise SystemExit('Invalid GitHub login')
    root = Path.home() / '.config/aiherd-auth'
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if 'github' in json.loads((root / 'providers.json').read_text()):
        raise SystemExit('GitHub is already configured')
    source = Path(__file__).resolve().parents[1] / 'subscribe/setup_cloudflare.py'
    spec = importlib.util.spec_from_file_location('cf', source)
    cf = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cf)
    endpoint = f'/accounts/{cf.ACCOUNT}/cfd_tunnel/{TUNNEL}/configurations'
    nonce = secrets.token_urlsafe(32)
    prefix = '/setup/github/' + nonce
    state = secrets.token_urlsafe(32)
    deadline = time.monotonic() + 3600
    manifest = {
        'name': f'AIHerd Sign In ({args.owner})',
        'url': HOST,
        'redirect_url': HOST + prefix + '/callback',
        'callback_urls': [HOST + '/callback/github'],
        'hook_attributes': {'url': HOST + '/github/events', 'active': False},
        'description': 'Sign in to AIHerd. No repository access or webhook events requested.',
        'public': True,
        'default_permissions': {},
        'default_events': [],
        'request_oauth_on_install': False,
    }
    done = False
    attempted = False

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(10)

        def log_message(self, *_):
            pass  # URL queries can contain GitHub's one-time code.

        def reply(self, code, body):
            raw = ('<!doctype html><meta charset="utf-8"><title>AIHerd setup</title>'
                   '<main style="max-width:600px;margin:10vh auto;font:18px/1.6 system-ui">'
                   + body + '</main>').encode()
            self.send_response(code)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(raw)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.send_header('X-Frame-Options', 'DENY')
            self.send_header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; form-action https://github.com; frame-ancestors 'none'; base-uri 'none'")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            nonlocal done, attempted
            url = urlsplit(self.path)
            if done or time.monotonic() >= deadline:
                return self.reply(410, 'This registration session has ended.')
            if url.path == prefix and not attempted:
                return self.reply(200, '<h1>Register AIHerd sign-in</h1>'
                    f'<p>Continue as <strong>{html.escape(args.owner)}</strong>, then click '
                    '<strong>Create GitHub App</strong> on GitHub. The callback and permissions are prefilled.</p>'
                    '<p>No repository access is requested. Credentials return directly to this server.</p>'
                    f'<form method="post" action="https://github.com/settings/apps/new?state={state}">'
                    f'<input type="hidden" name="manifest" value="{html.escape(json.dumps(manifest), quote=True)}">'
                    '<button style="padding:12px;font:inherit">Continue to GitHub</button></form>')
            if url.path != prefix + '/callback' or attempted:
                return self.reply(404, 'Not found.')
            query = parse_qs(url.query)
            if query.get('state') != [state] or len(query.get('code', [])) != 1:
                return self.reply(400, 'Invalid registration state.')
            code = query['code'][0]
            if not re.fullmatch(r'[A-Za-z0-9_-]{10,256}', code):
                return self.reply(400, 'Invalid registration code.')
            attempted = True
            try:
                request = Request(f'https://api.github.com/app-manifests/{code}/conversions',
                    data=b'{}', headers={'Accept': 'application/vnd.github+json',
                    'Content-Type': 'application/json', 'User-Agent': 'aih-auth-setup',
                    'X-GitHub-Api-Version': '2022-11-28'}, method='POST')
                with urlopen(request, timeout=20) as response:
                    data = json.load(response)
                install_credentials(root, data, args.owner)
                subprocess.run(['systemctl', '--user', 'restart', 'aih-auth.service'], check=True)
                done = True
                print('GitHub registered for expected owner; credentials saved and auth restarted.', flush=True)
                self.reply(200, '<h1>GitHub sign-in is configured</h1><p>Return to your herd and run <code>aih login</code>.</p>')
            except Exception:
                # Do not log an exception containing a code, token, or response body.
                done = True
                print('Registration could not be completed; inspect private configuration before retrying.', flush=True)
                self.reply(502, '<h1>Setup needs attention</h1><p>Return to the setup conversation. No credentials are displayed here.</p>')

    route = {'hostname': 'auth.aiherd.dev', 'path': '^' + prefix + '(/callback)?$',
             'service': f'http://127.0.0.1:{args.port}'}
    server = HTTPServer(('127.0.0.1', args.port), Handler)
    server.timeout = 1

    def stop(*_):
        nonlocal done
        done = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    config = cf.api('GET', endpoint)['config']
    config['ingress'].insert(0, route)
    try:
        cf.api('PUT', endpoint, {'config': config})
        save(root / 'github-registration.json', {'url': HOST + prefix, 'owner': args.owner,
                                                'expires_at': int(time.time()) + 3600})
        print('Registration URL: ' + HOST + prefix, flush=True)
        while not done and time.monotonic() < deadline:
            server.handle_request()
    finally:
        server.server_close()
        config = cf.api('GET', endpoint)['config']
        config['ingress'] = [r for r in config['ingress'] if r != route]
        cf.api('PUT', endpoint, {'config': config})


if __name__ == '__main__':
    main()
