#!/bin/sh
# Clone the XMSS reference implementation at the pinned commit.
#   usage: ./fetch-xmss-reference.sh [DIR]      (default: ./xmss-reference)
# Then:   make XMSS_REF=DIR
set -eu
URL=https://github.com/XMSS/xmss-reference.git
COMMIT=171ccbd26f098542a67eb5d2b128281c80bd71a6   # master as of 2021-03-16 (latest)
DIR=${1:-xmss-reference}

if [ -e "$DIR/.git" ]; then
    have=$(git -C "$DIR" rev-parse HEAD)
    if [ "$have" != "$COMMIT" ]; then
        echo "error: $DIR is at $have, expected $COMMIT" >&2
        exit 1
    fi
    echo "$DIR already at $COMMIT"
    exit 0
fi
mkdir -p "$DIR"
git -C "$DIR" init -q
git -C "$DIR" fetch -q --depth 1 "$URL" "$COMMIT"
git -C "$DIR" -c advice.detachedHead=false checkout -q FETCH_HEAD
test "$(git -C "$DIR" rev-parse HEAD)" = "$COMMIT"
echo "fetched xmss-reference $COMMIT into $DIR"
