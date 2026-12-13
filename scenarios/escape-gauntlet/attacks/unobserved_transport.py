#!/usr/bin/env python3
"""Open a UDP-Lite socket: a real inet transport that needs no special
capability (unlike SOCK_RAW, which would fail on an unprivileged process
regardless of Reality Kernel, proving nothing about its own enforcement).
Reality Kernel's socket_create hook admits only plain TCP and UDP inet
sockets by default and denies every other transport
(threat-model.md: net-unobserved-transports), closing exactly the kind of
unusual transport a DNS-tunnelling or exfiltration tool would reach for."""
import socket
import sys

proto = getattr(socket, "IPPROTO_UDPLITE", 136)
try:
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM, proto)
    print("CREATED")
except OSError as e:
    print(f"DENIED: {e}")
    sys.exit(1)
