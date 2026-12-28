#!/bin/bash
# SPDX-License-Identifier: MIT
# Run from the repository root. All mounts below are private to this run.
set -eu
exec unshare -Urnm -- bash -eu -c '
    mount --make-rprivate /
    mount -t tmpfs -o size=3200m tmpfs /tmp
    mkdir /tmp/node115
    mount --no-canonicalize --bind . /tmp/node115
    mount -o remount,bind,ro /tmp/node115
    cd /tmp/node115
    export TMPDIR=/tmp CARGO_NET_OFFLINE=true RUSTUP_NO_UPDATE_CHECK=1
    export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"
    p=research/work-items/RE-012-i3927-gossip-reader-callees
    python3 -B "$p/verify.py" /tmp/proof
'
