#!/bin/sh
# Copyright (c) 2026 Andrew Christison. MIT licence, see LICENSE.
# Makes throwaway certificates for the tests in the folder given.
set -e
mkdir -p "$1"
cd "$1"
new_request() {
  openssl req -new -newkey rsa:2048 -nodes -keyout "$1.key" -out "$1.csr" -subj "/CN=$2" 2>/dev/null
}
signed() {  # name, host
  new_request "$1" "$2"
  echo "subjectAltName=DNS:$2" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -sha256 \
    -extfile "$1.ext" -out "$1.pem" 2>/dev/null
}
new_request ca "Epistulae test authority"
echo "basicConstraints=critical,CA:TRUE" > ca.ext
openssl x509 -req -in ca.csr -signkey ca.key -days 30 -sha256 -extfile ca.ext -out ca.pem 2>/dev/null
signed good localhost
signed othername example.org
new_request bridge 127.0.0.1
openssl x509 -req -in bridge.csr -signkey bridge.key -days 30 -sha256 -out bridge.pem 2>/dev/null
