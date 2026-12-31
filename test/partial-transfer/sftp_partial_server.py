#!/usr/bin/env python3
# Copyright (C) 2026 Qore Technologies, s.r.o.
"""Minimal loopback SFTP v3 subsystem for testing SFTPClient partial-transfer cleanup."""
import os
import signal
import struct
import sys

FXP_INIT, FXP_VERSION, FXP_OPEN, FXP_CLOSE, FXP_READ, FXP_WRITE = 1, 2, 3, 4, 5, 6
FXP_LSTAT, FXP_FSTAT, FXP_REMOVE, FXP_REALPATH, FXP_STAT = 7, 8, 13, 16, 17
FXP_STATUS, FXP_HANDLE, FXP_DATA, FXP_NAME, FXP_ATTRS = 101, 102, 103, 104, 105
FX_OK, FX_EOF, FX_NO_SUCH_FILE, FX_PERMISSION_DENIED, FX_FAILURE, FX_OP_UNSUPPORTED = 0, 1, 2, 3, 4, 8
ATTR_SIZE, ATTR_PERMISSIONS = 0x1, 0x4
FXF_READ, FXF_WRITE, FXF_CREAT, FXF_TRUNC, FXF_EXCL = 0x1, 0x2, 0x8, 0x10, 0x20

root = os.path.realpath(sys.argv[1])
inp = sys.stdin.buffer
out = sys.stdout.buffer
handles = {}  # handle -> {"fd": int, "path": str, "name": str, "writes": int}
next_hid = 0


def read_exact(n):
    buf = b""
    while len(buf) < n:
        chunk = inp.read(n - len(buf))
        if not chunk:
            sys.exit(0)
        buf += chunk
    return buf


def send(ptype, payload):
    out.write(struct.pack(">IB", len(payload) + 1, ptype) + payload)
    out.flush()


def pack_str(b):
    return struct.pack(">I", len(b)) + b


def send_status(rid, code, msg=b""):
    send(FXP_STATUS, struct.pack(">II", rid, code) + pack_str(msg) + pack_str(b""))


def take_str(data, pos):
    (n,) = struct.unpack_from(">I", data, pos)
    return data[pos + 4 : pos + 4 + n], pos + 4 + n


def resolve_path(raw):
    rel = raw.decode("utf-8", "replace").lstrip("/")
    full = os.path.realpath(os.path.join(root, rel))
    if full != root and not full.startswith(root + os.sep):
        return None
    return full


while True:
    (length,) = struct.unpack(">I", read_exact(4))
    pkt = read_exact(length)
    ptype, data = pkt[0], pkt[1:]
    if ptype == FXP_INIT:
        send(FXP_VERSION, struct.pack(">I", 3))
        continue
    (rid,) = struct.unpack_from(">I", data, 0)
    if ptype == FXP_REALPATH:
        path, _ = take_str(data, 4)
        p = path if path.startswith(b"/") else b"/" + path
        send(FXP_NAME, struct.pack(">II", rid, 1) + pack_str(p) + pack_str(p) + struct.pack(">I", 0))
    elif ptype in (FXP_STAT, FXP_LSTAT):
        raw, _ = take_str(data, 4)
        full = resolve_path(raw)
        if not full or not os.path.exists(full):
            send_status(rid, FX_NO_SUCH_FILE)
        else:
            st = os.stat(full)
            send(FXP_ATTRS, struct.pack(">IIQI", rid, ATTR_SIZE | ATTR_PERMISSIONS, st.st_size, st.st_mode))
    elif ptype == FXP_OPEN:
        raw, pos = take_str(data, 4)
        (pflags,) = struct.unpack_from(">I", data, pos)
        full = resolve_path(raw)
        if not full:
            send_status(rid, FX_PERMISSION_DENIED)
            continue
        base = os.path.basename(full)
        if (pflags & FXF_EXCL) and base.startswith("refuse-excl-"):
            send_status(rid, FX_OP_UNSUPPORTED, b"EXCL unsupported")
            continue
        flags = 0
        if (pflags & FXF_READ) and (pflags & FXF_WRITE):
            flags |= os.O_RDWR
        elif pflags & FXF_WRITE:
            flags |= os.O_WRONLY
        else:
            flags |= os.O_RDONLY
        if pflags & FXF_CREAT:
            flags |= os.O_CREAT
        if pflags & FXF_TRUNC:
            flags |= os.O_TRUNC
        if (pflags & FXF_EXCL) and not base.startswith("ignore-excl-"):
            flags |= os.O_EXCL
        try:
            fd = os.open(full, flags, 0o644)
        except FileExistsError:
            # OpenSSH SFTP v3 returns SSH_FX_FAILURE on EEXIST
            send_status(rid, FX_FAILURE, b"File exists")
            continue
        except FileNotFoundError:
            send_status(rid, FX_NO_SUCH_FILE, b"No such file")
            continue
        except PermissionError:
            send_status(rid, FX_PERMISSION_DENIED, b"Permission denied")
            continue
        next_hid += 1
        h = str(next_hid).encode()
        handles[h] = {"fd": fd, "path": full, "name": os.path.basename(full), "writes": 0}
        send(FXP_HANDLE, struct.pack(">I", rid) + pack_str(h))
    elif ptype == FXP_WRITE:
        h, pos = take_str(data, 4)
        (offset,) = struct.unpack_from(">Q", data, pos)
        chunk, _ = take_str(data, pos + 8)
        entry = handles.get(h)
        if not entry:
            send_status(rid, FX_FAILURE, b"Invalid handle")
            continue
        entry["writes"] += 1
        if entry["name"].startswith("kill-write-") and entry["writes"] >= 2:
            # Kill the per-connection sshd parent so the TCP connection drops abruptly mid-write
            try:
                os.kill(os.getppid(), signal.SIGKILL)
            except OSError:
                pass
            os._exit(1)
        if entry["name"].startswith("refuse-write-") and entry["writes"] >= 2:
            send_status(rid, FX_FAILURE, b"Simulated write refusal")
            continue
        os.pwrite(entry["fd"], chunk, offset)
        send_status(rid, FX_OK)
    elif ptype == FXP_CLOSE:
        h, _ = take_str(data, 4)
        entry = handles.pop(h, None)
        if entry:
            os.close(entry["fd"])
        send_status(rid, FX_OK)
    elif ptype == FXP_REMOVE:
        raw, _ = take_str(data, 4)
        full = resolve_path(raw)
        if not full:
            send_status(rid, FX_PERMISSION_DENIED)
            continue
        if os.path.basename(full).startswith("refuse-remove-"):
            send_status(rid, FX_PERMISSION_DENIED, b"Simulated remove refusal")
            continue
        try:
            os.unlink(full)
            send_status(rid, FX_OK)
        except FileNotFoundError:
            send_status(rid, FX_NO_SUCH_FILE)
        except OSError:
            send_status(rid, FX_FAILURE)
    else:
        send_status(rid, FX_FAILURE, b"Unsupported")
