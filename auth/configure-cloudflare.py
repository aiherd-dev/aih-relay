#!/usr/bin/env python3
"""Check or activate the existing auth tunnel's origin; preserve unrelated routes."""
import argparse
import importlib.util
from pathlib import Path

HOST = 'auth.aiherd.dev'
TUNNEL = '3dbc5026-d4b8-4b39-94e6-b23216db54f6'
ORIGIN = 'http://127.0.0.1:8101'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    path = Path(__file__).resolve().parents[1] / 'subscribe/setup_cloudflare.py'
    spec = importlib.util.spec_from_file_location('cf', path)
    cf = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cf)
    tunnel = cf.api('GET', f'/accounts/{cf.ACCOUNT}/cfd_tunnel/{TUNNEL}')
    if tunnel['name'] != 'aiherd-auth' or tunnel.get('deleted_at'):
        raise SystemExit('Unexpected tunnel identity')
    endpoint = f'/accounts/{cf.ACCOUNT}/cfd_tunnel/{TUNNEL}/configurations'
    config = cf.api('GET', endpoint)['config']
    routes = [r for r in config['ingress'] if r.get('hostname') == HOST]
    if len(routes) != 1 or routes[0].get('service') not in ('http_status:503', ORIGIN):
        raise SystemExit('Conflicting or missing auth route; refusing overwrite')
    zones = cf.api('GET', '/zones?name=aiherd.dev')
    if len(zones) != 1:
        raise SystemExit('Expected one aiherd.dev zone')
    records = cf.api('GET', f"/zones/{zones[0]['id']}/dns_records?name={HOST}")
    if len(records) != 1 or records[0]['type'] != 'CNAME' or records[0]['content'] != f'{TUNNEL}.cfargotunnel.com' or not records[0]['proxied']:
        raise SystemExit('Conflicting DNS; refusing overwrite')
    if routes[0]['service'] != ORIGIN:
        if not args.apply:
            raise SystemExit('Auth route is in maintenance mode; --apply activates the local service')
        routes[0]['service'] = ORIGIN
        cf.api('PUT', endpoint, {'config': config})
    print(f'{HOST} -> {ORIGIN}; DNS and tunnel identity verified')


if __name__ == '__main__':
    main()
