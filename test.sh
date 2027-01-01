#!/bin/sh
# Copyright (c) 2026 Andrew Christison. MIT licence, see LICENSE.
# Builds everything and runs the tests. Needs the openssl command for
# throwaway certificates.
set -e
cd "$(dirname "$0")"
./build.sh
sh tests/make-certs.sh build/certs
fpc -v0 -vew -gl -Fusrc/engine -Fusrc/platform -Futests -FUbuild/units -obuild/runtests tests/runtests.lpr
SSL_CERT_FILE="$PWD/build/certs/ca.pem" build/runtests "$@"
