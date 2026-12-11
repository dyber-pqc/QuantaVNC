#!/usr/bin/env bash
# Fetch the pinned liboqs release into DIR (default /tmp/liboqs).
#
# The tag is fetched and checked against the expected commit, so a moved
# or re-created tag is refused. To update liboqs, change both values.
#
# Usage: fetch-liboqs.sh [DIR]

set -euo pipefail

LIBOQS_REPO=https://github.com/open-quantum-safe/liboqs.git
LIBOQS_TAG=0.16.0
LIBOQS_COMMIT=5a1a854b0dc9f2141bdc771c555ee60c37950183

dir=${1:-/tmp/liboqs}
rm -rf "$dir"
git init -q "$dir"
git -C "$dir" remote add origin "$LIBOQS_REPO"
git -C "$dir" fetch -q --depth 1 origin "refs/tags/$LIBOQS_TAG"
git -C "$dir" checkout -q FETCH_HEAD
got=$(git -C "$dir" rev-parse HEAD)
if [ "$got" != "$LIBOQS_COMMIT" ]; then
    echo "liboqs $LIBOQS_TAG is $got, expected $LIBOQS_COMMIT" >&2
    exit 1
fi
echo "liboqs $LIBOQS_TAG ($LIBOQS_COMMIT)"
