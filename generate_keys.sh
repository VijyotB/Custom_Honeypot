#!/usr/bin/env bash
# Generate a 2048-bit RSA host key for the honeypot SSH server.
ssh-keygen -t rsa -b 2048 -f server.key -N "" -q
echo "[+] Host key generated: server.key"
