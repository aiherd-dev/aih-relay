#!/usr/bin/env python3
"""Set the Apple association MIME type at Cloudflare; dry-run unless --apply.

Preserves GitHub Pages origin addresses and existing header-transform rules.
Uses the same ~/.cloudflare.env credentials as the deployment helpers.
"""
import argparse
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location('cloudflare', Path(__file__).resolve().parents[1] / 'subscribe/setup_cloudflare.py')
cf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cf)
apply = argparse.ArgumentParser()
apply.add_argument('--apply', action='store_true')
args = apply.parse_args()
zone = cf.zone_id()
phase = 'http_response_headers_transform'
rule = {
    'description': 'AIHerd Apple universal-link association JSON',
    'expression': '(http.host eq "aiherd.dev" and http.request.uri.path eq "/.well-known/apple-app-site-association")',
    'action': 'rewrite', 'enabled': True,
    'action_parameters': {'headers': {'content-type': {'operation': 'set', 'value': 'application/json'}}},
}
rulesets = cf.api('GET', f'/zones/{zone}/rulesets')
existing = next((r for r in rulesets if r['phase'] == phase and r['kind'] == 'zone'), None)
rules = cf.api('GET', f'/zones/{zone}/rulesets/{existing["id"]}').get('rules', []) if existing else []
# API-only fields must not be sent back in a ruleset update.
allowed = {'action', 'action_parameters', 'expression', 'description', 'enabled', 'ref', 'logging'}
rules = [{k: v for k, v in r.items() if k in allowed} for r in rules if r.get('description') != rule['description']]
rules.append(rule)
print('Set application/json on the Apple association path; preserve other header rules.')
records = [r for r in cf.api('GET', f'/zones/{zone}/dns_records?name=aiherd.dev') if r['type'] in ('A', 'AAAA', 'CNAME')]
if not records:
    raise SystemExit('No apex origin records found')
print('Enable Cloudflare proxy on existing apex origins:', [r['content'] for r in records])
if not args.apply:
    raise SystemExit('Dry run; pass --apply to deploy')
body = {'name': 'AIHerd response headers', 'kind': 'zone', 'phase': phase, 'rules': rules}
if existing:
    cf.api('PUT', f'/zones/{zone}/rulesets/{existing["id"]}', body)
else:
    cf.api('POST', f'/zones/{zone}/rulesets', body)
for r in records:
    if not r['proxied']:
        cf.api('PATCH', f'/zones/{zone}/dns_records/{r["id"]}', {'proxied': True})
print('Applied app-link response configuration.')
