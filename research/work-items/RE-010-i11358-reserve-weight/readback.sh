#!/bin/bash
# SPDX-License-Identifier: MIT
# Run from a checkout containing both this packet and the arm-66 handler.
# The overlays live only in this process's mount namespace.
set -eu
export TMPDIR="${TMPDIR:-/tmp}"
export PACKET="$(cd "$(dirname "$0")" && pwd)"
exec unshare -Urnm -- bash -eu -c '
    mount --make-rprivate /
    ip link set lo up
    p="$PACKET"
    src=src/hl-node/src
    a="$src/block_actions.rs"
    mod="$src/block_actions/tests"
    it=src/hl-node/tests/activation_fee.rs
    test -f "$src/block_actions/reserve_weight.rs"
    test "$(grep -cx "    mod reserve_weight;" "$a")" = 1
    tmp=$(mktemp -d "$TMPDIR/readback-XXXXXX")
    mount -t tmpfs -o size=64m tmpfs "$tmp"
    cp -R "$mod" "$tmp/tests"
    cp "$p/readback.rs" "$tmp/tests/reserve_readback.rs"
    sed "/^    mod reserve_weight;$/a\\    mod reserve_readback;" "$a" > "$tmp/actions.rs"
    cat "$it" "$p/signed.rs" > "$tmp/activation.rs"
    mount --bind "$tmp/tests" "$mod"
    mount --bind "$tmp/actions.rs" "$a"
    mount --bind "$tmp/activation.rs" "$it"
    export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
    runner() {
        cargo +1.95.0 test --locked --offline --message-format short \
          --manifest-path src/hl-node/Cargo.toml "$@"
    }
    runner --lib -- reserve_readback reserve_weight state_clocks --test-threads=1
    runner --test activation_fee -- reserve_weight --test-threads=1
'
