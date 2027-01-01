#!/bin/sh
# Copyright (c) 2026 Andrew Christison. MIT licence, see LICENSE.
# Puts Homebrew's OpenSSL beside the program in the folder given, so that it
# also runs on a Mac without Homebrew. The program looks there first.
set -e
folder="$1"
source="$(brew --prefix openssl@3)/lib"
for name in libcrypto.3.dylib libssl.3.dylib; do
  cp -f "$source/$name" "$folder/$name"
  chmod u+w "$folder/$name"
  install_name_tool -id "@loader_path/$name" "$folder/$name"
done
# libssl names libcrypto by its place in Homebrew
old="$(otool -L "$folder/libssl.3.dylib" | awk '/libcrypto/ {print $1; exit}')"
install_name_tool -change "$old" "@loader_path/libcrypto.3.dylib" "$folder/libssl.3.dylib"
# changing a library breaks its signature, and the Mac refuses unsigned code
codesign --force --sign - "$folder/libcrypto.3.dylib" "$folder/libssl.3.dylib"
