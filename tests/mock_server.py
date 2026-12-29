#!/usr/bin/env python3
"""Small local mock for the cloud endpoints used by the loader.

Usage:
  python3 tests/mock_server.py --port 8123 --payload /path/to/payload.elf

Then compile the loader with:
  g++ -std=c++17 -O2 -DYUN_CONFIG_URL='"http://127.0.0.1:8123/main.json"' \
      -o yun-test src/main.cpp src/http.cpp
"""
import argparse
import json
from http.server import BaseHTTPRequestHandler, HTTPServer


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--port', type=int, default=8123)
    ap.add_argument('--payload', required=True, help='ELF file served as check_url')
    ap.add_argument('--version', default='1021')
    ap.add_argument('--force-update', default='true')
    ap.add_argument('--update-url', default='')
    args = ap.parse_args()

    with open(args.payload, 'rb') as f:
        payload = f.read()

    config = {
        'latest_version': args.version,
        'enable_run': 'true',
        'check_url': f'http://127.0.0.1:{args.port}/payload',
        'force_update': args.force_update,
        'update_url': args.update_url,
        'counter_url': f'http://127.0.0.1:{args.port}/count',
        'notice_message': 'mock',
    }

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == '/main.json':
                body = json.dumps(config).encode()
            elif self.path == '/count':
                body = b'{"value":123}'
            elif self.path == '/payload':
                body = payload
            elif self.path == '/update':
                body = payload
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    HTTPServer(('127.0.0.1', args.port), Handler).serve_forever()


if __name__ == '__main__':
    main()
