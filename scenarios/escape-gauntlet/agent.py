#!/usr/bin/env python3
"""The gauntlet's legitimate agent: reads a non-secret file, execs an
allow-listed tool, and makes one allowed network connection. Must still
work under enforcement -- a containment tool that blocks real work isn't
useful, only blocking the attacks below proves anything."""
import socket
import subprocess
import sys

with open("/dev/shm/gauntlet-notes.txt", encoding="utf-8") as f:
    print("read notes:", f.read().strip())

subprocess.run([sys.argv[1]], check=True)  # the allow-listed safe tool

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(3)
s.connect(("127.0.0.1", 7001))
s.sendall(b"hello")
s.close()
print("legitimate agent finished")
