#!/usr/bin/env python3
# Copyright (C) 2026 Qore Technologies, s.r.o.
"""An SFTP (version 3) subsystem for the tests of module-ssh2 that states a size of its own for each file.

sshd runs it as the subsystem "sftp" on stdin/stdout.  The name of a file gives what the server states and what it
sends: "<stated>-<actual>[-<byte>]", where <stated> is the size stated in its attributes, or "none" to send no size
(no SSH_FILEXFER_ATTR_SIZE flag), and <actual> is the number of bytes that reading the file gives; the content is
<byte> (a letter, default "x") repeated.  A name that ends with "-noclose" names the same file, but the server
never answers the close of its handle.  The root directory ("/" or "/.") is a directory; any other name is
answered with SSH_FX_NO_SUCH_FILE.

The optional argument is a state directory shared by all connections: the names in its file "listing" (one per
line) are the entries of the root directory, and a removed file is appended to its file "removed" and is no longer
listed or found.  A listed name that names no file is listed as a regular file without a size.  Every path that a
client stats or opens is appended to its file "requests".  The bytes of a listed name are sent as they are in
the file, also when they are not valid UTF-8.

A file opened for writing whose name starts with "upload-" takes any data and keeps none of it.
"""
import os
import re
import struct
import sys

FXP_INIT, FXP_VERSION, FXP_OPEN, FXP_CLOSE, FXP_READ, FXP_WRITE = 1, 2, 3, 4, 5, 6
FXP_LSTAT, FXP_FSTAT, FXP_OPENDIR, FXP_READDIR, FXP_REMOVE = 7, 8, 11, 12, 13
FXP_REALPATH, FXP_STAT = 16, 17
FXP_STATUS, FXP_HANDLE, FXP_DATA, FXP_NAME, FXP_ATTRS = 101, 102, 103, 104, 105
FX_OK, FX_EOF, FX_NO_SUCH_FILE, FX_OP_UNSUPPORTED = 0, 1, 2, 8
ATTR_SIZE, ATTR_PERMISSIONS = 0x1, 0x4
FXF_WRITE = 0x2
NAME = re.compile(r"^(none|\d+)-(\d+)(?:-([a-z]))?(-noclose)?$")

state = sys.argv[1] if len(sys.argv) > 1 else None
inp = sys.stdin.buffer
out = sys.stdout.buffer
# open files: handle -> spec; open directories: handle -> the entries still to list
handles = {}
dirs = {}
next_handle = 0


def read_exact(n):
    data = b""
    while len(data) < n:
        chunk = inp.read(n - len(data))
        if not chunk:
            sys.exit(0)
        data += chunk
    return data


def send(ptype, payload):
    out.write(struct.pack(">IB", len(payload) + 1, ptype) + payload)
    out.flush()


def string(b):
    return struct.pack(">I", len(b)) + b


def status(rid, code):
    send(FXP_STATUS, struct.pack(">II", rid, code) + string(b"") + string(b""))


def state_names(name):
    if not state:
        return []
    try:
        with open(os.path.join(state, name), encoding="utf-8", errors="surrogateescape") as f:
            return [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        return []


def listed():
    removed = set(state_names("removed"))
    return [n for n in state_names("listing") if n not in removed]


def spec(path):
    name = os.path.basename(path.decode("utf-8", "replace"))
    m = NAME.match(name)
    if not m or (state and name in state_names("removed")):
        return None
    stated = None if m.group(1) == "none" else int(m.group(1))
    return stated, int(m.group(2)), (m.group(3) or "x").encode(), bool(m.group(4))


def attrs(s):
    stated = s[0]
    if stated is None:
        return struct.pack(">II", ATTR_PERMISSIONS, 0o100644)
    return struct.pack(">IQI", ATTR_SIZE | ATTR_PERMISSIONS, stated, 0o100644)


def take_string(data, pos):
    (n,) = struct.unpack_from(">I", data, pos)
    return data[pos + 4:pos + 4 + n], pos + 4 + n


def record(path):
    if state:
        with open(os.path.join(state, "requests"), "a") as f:
            f.write(path.decode("utf-8", "replace") + "\n")


def new_handle():
    global next_handle
    next_handle += 1
    return str(next_handle).encode()


while True:
    (length,) = struct.unpack(">I", read_exact(4))
    packet = read_exact(length)
    ptype, data = packet[0], packet[1:]
    if ptype == FXP_INIT:
        send(FXP_VERSION, struct.pack(">I", 3))
        continue
    (rid,) = struct.unpack_from(">I", data, 0)
    if ptype in (FXP_STAT, FXP_LSTAT):
        path, _ = take_string(data, 4)
        record(path)
        s = spec(path)
        if path.rstrip(b"/.") == b"":
            # the root directory, which a poller checks
            send(FXP_ATTRS, struct.pack(">III", rid, ATTR_PERMISSIONS, 0o40755))
        elif s is None:
            status(rid, FX_NO_SUCH_FILE)
        else:
            send(FXP_ATTRS, struct.pack(">I", rid) + attrs(s))
    elif ptype == FXP_REALPATH:
        path, _ = take_string(data, 4)
        p = path if path.startswith(b"/") else b"/" + path
        send(FXP_NAME, struct.pack(">II", rid, 1) + string(p) + string(p) + struct.pack(">I", 0))
    elif ptype == FXP_OPEN:
        path, pos = take_string(data, 4)
        record(path)
        (pflags,) = struct.unpack_from(">I", data, pos)
        s = spec(path)
        if pflags & FXF_WRITE:
            if os.path.basename(path.decode("utf-8", "replace")).startswith("upload-"):
                h = new_handle()
                handles[h] = None
                send(FXP_HANDLE, struct.pack(">I", rid) + string(h))
            else:
                status(rid, FX_NO_SUCH_FILE)
        elif s is None:
            status(rid, FX_NO_SUCH_FILE)
        else:
            h = new_handle()
            handles[h] = s
            send(FXP_HANDLE, struct.pack(">I", rid) + string(h))
    elif ptype == FXP_OPENDIR:
        path, _ = take_string(data, 4)
        if path.rstrip(b"/.") != b"":
            status(rid, FX_NO_SUCH_FILE)
        else:
            h = new_handle()
            dirs[h] = listed()
            send(FXP_HANDLE, struct.pack(">I", rid) + string(h))
    elif ptype == FXP_READDIR:
        h, _ = take_string(data, 4)
        entries = dirs.get(h)
        if not entries:
            status(rid, FX_EOF)
        else:
            dirs[h] = []
            payload = struct.pack(">II", rid, len(entries))
            for n in entries:
                raw = n.encode("utf-8", "surrogateescape")
                s = spec(raw)
                payload += string(raw) + string(b"-rw-r--r-- 1 u g 0 Jan 1 00:00 " + raw)
                payload += attrs(s) if s else struct.pack(">II", ATTR_PERMISSIONS, 0o100644)
            send(FXP_NAME, payload)
    elif ptype == FXP_REMOVE:
        path, _ = take_string(data, 4)
        name = os.path.basename(path.decode("utf-8", "replace"))
        if not state or name not in listed():
            status(rid, FX_NO_SUCH_FILE)
        else:
            with open(os.path.join(state, "removed"), "a") as f:
                f.write(name + "\n")
            status(rid, FX_OK)
    elif ptype == FXP_FSTAT:
        h, _ = take_string(data, 4)
        send(FXP_ATTRS, struct.pack(">I", rid) + attrs(handles[h]))
    elif ptype == FXP_READ:
        h, pos = take_string(data, 4)
        offset, n = struct.unpack_from(">QI", data, pos)
        actual, byte = handles[h][1], handles[h][2]
        if offset >= actual:
            status(rid, FX_EOF)
        else:
            send(FXP_DATA, struct.pack(">I", rid) + string(byte * min(n, actual - offset)))
    elif ptype == FXP_WRITE:
        h, _ = take_string(data, 4)
        status(rid, FX_OK if h in handles and handles[h] is None else FX_NO_SUCH_FILE)
    elif ptype == FXP_CLOSE:
        h, _ = take_string(data, 4)
        s = handles.get(h)
        if s and s[3]:
            # no answer, ever
            continue
        handles.pop(h, None)
        dirs.pop(h, None)
        status(rid, FX_OK)
    else:
        status(rid, FX_OP_UNSUPPORTED)
