#!/bin/sh
# Sparse-clone the liboqs stateful-signature KAT files used by crosscheck.py.
#   usage: ./fetch-liboqs-kats.sh [DIR]   (default: ./liboqs-kats)
# KATs end up in DIR/tests/KATs/sig_stfl/xmss/*.rsp (liboqs is MIT licensed).
set -eu
URL=https://github.com/open-quantum-safe/liboqs.git
COMMIT=53cad902c0e2b9104de2497c0cf2c86d1f6a2b83   # tag 0.17.0
DIR=${1:-liboqs-kats}

mkdir -p "$DIR"
git -C "$DIR" init -q
git -C "$DIR" sparse-checkout set --no-cone /tests/KATs/sig_stfl/xmss/
git -C "$DIR" fetch -q --depth 1 --filter=blob:none "$URL" "$COMMIT"
git -C "$DIR" -c advice.detachedHead=false checkout -q FETCH_HEAD
test "$(git -C "$DIR" rev-parse HEAD)" = "$COMMIT"
echo "fetched liboqs $COMMIT KATs into $DIR/tests/KATs/sig_stfl/xmss"
