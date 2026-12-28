"""Tiny synthetic lab website for unseen.test (plain Python, no install needed).

Usage:  python lab/serve_lab.py            -> http://unseen.test:8080
Needs a hosts entry:  127.0.0.1 unseen.test   (see README)
"""
import functools
import http.server
import socketserver
import sys
from pathlib import Path

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
SITE = Path(__file__).resolve().parent / "site"
Handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(SITE))

with socketserver.TCPServer(("127.0.0.1", PORT), Handler) as httpd:
    print(f"Lab site for unseen.test on http://unseen.test:{PORT}  (Ctrl+C to stop)")
    httpd.serve_forever()
