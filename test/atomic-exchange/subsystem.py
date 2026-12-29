#!/usr/bin/env python3
# Copyright 2026 Qore Technologies, s.r.o.
# SPDX-License-Identifier: MIT
"""Forward SFTP v3 requests to OpenSSH; inject faults at acknowledged protocol boundaries."""
from pathlib import Path
import hashlib
import os
import signal
import struct
import subprocess
import sys

root, executable = sys.argv[1:]
root = Path(root)


def packet(stream):
    header = stream.read(4)
    if not header:
        raise EOFError
    size, = struct.unpack(">I", header)
    if not 0 < size <= 1024 * 1024:
        raise ValueError("invalid SFTP packet size")
    body = stream.read(size)
    if len(body) != size:
        raise EOFError
    return body


def send(stream, body):
    stream.write(struct.pack(">I", len(body)) + body)
    stream.flush()


def status(request, code):
    return bytes([101]) + request[1:5] + struct.pack(">III", code, 0, 0)


def string(data):
    size, = struct.unpack_from(">I", data)
    return data[4:4 + size], data[4 + size:]


def hardlink(request):
    return request[0] == 200 and string(request[5:])[0] == b"hardlink@openssh.com"


def step_of(request):
    """The step of a publication that a request belongs to."""
    if hardlink(request):
        return "link"
    return {6: "write", 13: "remove", 200: "rename"}.get(request[0])


def forward(server, req):
    send(server.stdin, req)
    return packet(server.stdout)


def kill_connection():
    """End the sshd process of this session, which the test's own server started for it."""
    pid = os.getppid()
    while not Path(f"/proc/{pid}/comm").read_text().startswith("sshd"):
        # a shell between sshd and this process
        pid = int(Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[1])
    os.kill(pid, signal.SIGKILL)


def serve(server):
    paused = False
    while True:
        request = packet(sys.stdin.buffer)
        operation = request[0]
        fault_file = root / "fault"
        fault = fault_file.read_text() if fault_file.exists() else ""
        # "silent-<step>-before" or "-after": from this step on nothing is answered, before or after the server has done
        # it; with "cut-", sshd does not answer either, as nothing arrives there any more
        how, _, when = fault.partition("-")
        if how in ("silent", "cut") and when.rpartition("-")[0] == step_of(request):
            if when.endswith("-after"):
                forward(server, request)
            if how == "cut":
                (root / "relay-hold").write_bytes(b"hold")
                (root / "relay-held").read_bytes()
            # until the client has given up the connection
            sys.stdin.buffer.read()
            return
        if fault == "no-replace" and operation in (3, 13, 18):
            def mapped(path):
                parent, name = os.fsdecode(path).rsplit("/", 1)
                folder = {"/inbound": "in", "/staging": "stage"}[parent]
                local = os.fsencode(root / folder / name)
                return struct.pack(">I", len(local)) + local

            source, rest = string(request[5:])
            if operation == 18:
                target, _ = string(rest)
                rest = mapped(target)
            request = request[:5] + mapped(source) + rest
        if operation == 18 and fault == "no-replace":
            source, rest = string(request[5:])
            target, _ = string(rest)
            try:
                os.link(source, target)
                os.unlink(source)
                reply = status(request, 0)
            except FileExistsError:
                reply = status(request, 4)
        elif hardlink(request) and fault == "lose-link":
            # the channel ends before the server gets the request
            return
        elif hardlink(request) and fault == "drop-link":
            # the channel ends after the server has created the link
            forward(server, request)
            return
        elif hardlink(request) and fault == "kill-link":
            # the server has created the link, then the whole connection breaks before the answer
            forward(server, request)
            kill_connection()
            return
        elif hardlink(request) and fault.startswith("lost-link-"):
            # the server creates the link, but reports that it has lost a connection of its own
            forward(server, request)
            reply = status(request, int(fault[10:]))
        elif hardlink(request) and fault == "bad-reply":
            # an answer to another request
            forward(server, request)
            reply = status(b"\0\xff\xff\xff\xff", 0)
        elif hardlink(request) and fault.startswith("no-links-"):
            # a file system without hard links; an existing name is reported first
            target, _ = string(string(string(request[5:])[1])[1])
            reply = status(request, 4 if os.path.lexists(target) else int(fault[9:]))
        elif hardlink(request) and fault in ("link-error", "link-error-drop") and not request.endswith(b".link"):
            reply = status(request, 4)
        elif operation == 1 and fault in ("hold-close", "hold-close-tell"):
            # from now on the server gets nothing more: the client has the version, but no answer to its next request
            reply = forward(server, request)
            (root / "relay-hold").write_bytes(b"tell" if fault.endswith("tell") else b"hold")
            (root / "relay-held").read_bytes()
        elif operation == 13 and fault == "kill-remove":
            # the whole connection breaks when the client removes the stage
            kill_connection()
            return
        elif operation == 7 and fault == "link-error-drop":
            # the connection ends when the client looks at the final path
            return
        elif operation == 6 and fault == "write-error":
            reply = status(request, 4)
        else:
            reply = forward(server, request)
            if operation == 12 and reply[0] == 104 and fault == "missing-size":
                # A valid SFTP v3 NAME entry with permissions but no size attribute.
                name = hashlib.sha256(b"abc").hexdigest().encode() + b".member"
                reply = (reply[:5] + struct.pack(">II", 1, len(name)) + name
                         + struct.pack(">III", 0, 4, 0o100600))
            elif operation == 1 and fault == "no-extension":
                reply = reply[:5]
            elif operation == 1 and fault == "no-hardlink":
                reply = reply.replace(b"hardlink@", b"hardlinx@")
            elif operation == 4 and fault == "stall-close":
                # Wait for the client to abandon the transport after the missing acknowledgement.
                sys.stdin.buffer.read()
                return
            elif operation == 4 and fault == "close-error":
                reply = status(request, 4)
            elif operation == 200 and fault == "drop-commit":
                return
            elif operation == 5 and fault == "short-read":
                reply = status(request, 1)
            elif operation == 5 and fault == "pause-read" and not paused:
                paused = True
                with (root / "gate-ready").open("wb", buffering=0) as ready:
                    ready.write(bytes([1]))
                with (root / "gate-release").open("rb", buffering=0) as release:
                    release.read(1)
            elif operation == 5 and fault == "replace-during-read" and not (root / "read-barrier").exists():
                # The first data reply is available but the downloader has not received it.
                visible = (root / "local/member").read_bytes()
                (root / "read-barrier").write_bytes(visible)
                (root / "replacement").replace(root / "in/member")
        send(sys.stdout.buffer, reply)


with subprocess.Popen([executable], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as server:
    try:
        serve(server)
    except EOFError:
        pass
    finally:
        server.stdin.close()
