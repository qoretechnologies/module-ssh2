#!/usr/bin/env python3
# Copyright (C) 2026 Qore Technologies, s.r.o.
"""Listens on 127.0.0.1 with a port of the system's choice, prints the port, and serves each connection with
"sshd -i" and the configuration given; it ends with its connections on SIGTERM or when stdin is closed."""
import selectors
import signal
import socket
import subprocess
import sys

sshd, config = sys.argv[1], sys.argv[2]


def stop(signum, frame):
    raise SystemExit(0)


signal.signal(signal.SIGTERM, stop)
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.bind(("127.0.0.1", 0))
srv.listen(8)
print(srv.getsockname()[1], flush=True)
children = []
sel = selectors.DefaultSelector()
sel.register(srv, selectors.EVENT_READ)
sel.register(sys.stdin, selectors.EVENT_READ)
try:
    while True:
        for key, _ in sel.select():
            if key.fileobj is srv:
                conn, _ = srv.accept()
                children.append(subprocess.Popen([sshd, "-i", "-f", config, "-e"], stdin=conn, stdout=conn,
                    stderr=subprocess.DEVNULL))
                conn.close()
            elif not sys.stdin.buffer.read1(4096):
                raise SystemExit(0)
finally:
    for c in children:
        if c.poll() is None:
            c.kill()
        c.wait()
