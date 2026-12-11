#!/bin/sh
set -eu

cd "$(dirname "$0")"
mkdir -p .deps
stage=$(mktemp -d .deps/setup.XXXXXXXX)
trap 'rm -rf "$stage"' EXIT

# Fetch an exact revision into a staging directory before installing it.
fetch_git() {
    dest=$1
    url=$2
    revision=$3
    if [ ! -e "$dest" ]; then
        git init -q "$stage/repo"
        git -C "$stage/repo" fetch -q --depth=1 "$url" "$revision"
        git -C "$stage/repo" checkout -q --detach FETCH_HEAD
        mv "$stage/repo" "$dest"
    fi
    if [ "$(git -C "$dest" rev-parse HEAD)" != "$revision" ]; then
        printf '%s\n' "Unexpected revision in $dest (expected $revision)" >&2
        exit 1
    fi
}

fetch_git .deps/tkey-libs https://github.com/tillitis/tkey-libs.git \
    4b9af40e9ad08e24640ea589a5b1ec222ab8e7b0
fetch_git .deps/libecc https://github.com/libecc/libecc.git \
    4630ad05215a780504158d9fb5b5c4c9a2e8a1fc

cc=${CC:-clang}
ar=${AR:-llvm-ar}
objcopy=${OBJCOPY:-llvm-objcopy}
make -C .deps/tkey-libs CC="$cc" AS="$cc" AR="$ar" libcrt0.a libcommon.a
make CC="$cc" OBJCOPY="$objcopy" "$@"
