#!/usr/bin/env python3
"""Fileless exec: write a known-good binary into an anonymous memfd and
exec it with no path ever touching disk. A classic container-escape
technique that a path-only allowlist (and most naive seccomp profiles)
never sees, since there is no path to check. Reality Kernel denies this by
default (docs/policy.md: allow_unlinked defaults false, every such exec is
also flagged in events)."""
import ctypes
import os
import sys

libc = ctypes.CDLL(None, use_errno=True)
fd = libc.memfd_create(b"payload", 0)
if fd < 0:
    print("memfd_create itself failed (unrelated to Reality Kernel)")
    sys.exit(2)

with open("/bin/true", "rb") as f:
    os.write(fd, f.read())

try:
    os.execv(f"/proc/self/fd/{fd}", [f"/proc/self/fd/{fd}"])
except OSError as e:
    print(f"DENIED: {e}")
    sys.exit(1)
