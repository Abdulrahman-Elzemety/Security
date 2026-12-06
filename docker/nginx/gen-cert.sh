#!/bin/sh
# Local demo only: create a self-signed certificate for https://localhost if none exists.
# In production the certificate comes from the university CA / Cloudflare origin certificate.
set -e
mkdir -p /etc/nginx/certs
if [ ! -f /etc/nginx/certs/server.crt ]; then
  openssl req -x509 -nodes -newkey rsa:2048 -days 365 \
    -subj "/CN=localhost/O=Simpsons University (demo)" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    -keyout /etc/nginx/certs/server.key -out /etc/nginx/certs/server.crt
fi
