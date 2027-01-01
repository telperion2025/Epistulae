#!/bin/sh
# Builds the command-line tool as build/epistulae.
set -e
cd "$(dirname "$0")"
mkdir -p build/units
fpc -v0 -vew -O2 -Xs -Fusrc/engine -Fusrc/platform -FUbuild/units -obuild/epistulae src/cli/epistulae.lpr
echo "Built build/epistulae"
