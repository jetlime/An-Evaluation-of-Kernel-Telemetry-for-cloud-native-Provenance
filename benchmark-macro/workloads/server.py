#!/usr/bin/env python3
"""Tiny threaded HTTP server for the network activity context.

httperf hammers this server with many short-lived connections; a single-threaded
``python3 -m http.server`` would serialize them and become the bottleneck (and,
under a provenance capture's syscall hooks, serialize even worse). Using
ThreadingHTTPServer keeps the kernel's accept() path — the witness we measure —
the thing under load rather than the Python GIL.

Usage: server.py [PORT] [DOCROOT]
"""

import os
import sys
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
docroot = sys.argv[2] if len(sys.argv) > 2 else os.getcwd()

handler = partial(SimpleHTTPRequestHandler, directory=docroot)
httpd = ThreadingHTTPServer(("0.0.0.0", port), handler)
print(f"serving {docroot} on 0.0.0.0:{port}", flush=True)
httpd.serve_forever()
