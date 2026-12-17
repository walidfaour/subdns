#!/bin/sh
set -eu
cd "$(dirname "$0")"
output=${1:-subdns-linux-x86_64.tar.gz}
stage="/tmp/subdns-release-$$"
mkdir -p "$stage/subdns/lib" "$stage/subdns/licenses"
cp subdns subdns-resolver-check "$stage/subdns/"
cp ./*.rs ./*.c ./*.sh ./*.py ./*.md "$stage/subdns/"
cp Cargo.toml Cargo.lock "$stage/subdns/"
cp ./default-resolvers.txt "$stage/subdns/"
if ls ./lib/*.so.* >/dev/null 2>&1; then
    cp ./lib/*.so.* "$stage/subdns/lib/"
fi
cp ./licenses/*.copyright "$stage/subdns/licenses/"
chmod 755 "$stage/subdns/subdns" "$stage/subdns/subdns-resolver-check" \
    "$stage/subdns/"*.sh
chmod 644 "$stage/subdns/"*.rs "$stage/subdns/"*.c \
    "$stage/subdns/"*.py "$stage/subdns/"*.md \
    "$stage/subdns/Cargo.toml" "$stage/subdns/Cargo.lock" \
    "$stage/subdns/default-resolvers.txt" \
    "$stage/subdns/licenses/"*
if ls "$stage/subdns/lib/"*.so.* >/dev/null 2>&1; then
    chmod 644 "$stage/subdns/lib/"*.so.*
fi
tar --sort=name --owner=0 --group=0 --numeric-owner \
    -czf "$output" -C "$stage" subdns
