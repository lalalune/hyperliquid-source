#!/usr/bin/env bash
# Static probes only. The archive is read by verify.py and never executed.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(pwd)
export CARGO_TARGET_DIR="$root/work/l1-envelope/deps-remap"
export RUSTFLAGS="--remap-path-prefix=$root=/probe"
cargo +1.95.0 build --release -j 4 --offline --locked \
    --manifest-path research/work-items/RE-010-alt-action-serializers/harness/Cargo.toml \
    --lib -p node115-alt-trading-action-serialize -p rmp-serde -p serde
for pass in first second control; do
    dir="$root/work/l1-envelope/$pass"
    mkdir -p "$dir"
    cp "$here/envelope.rs" "$dir/envelope.rs"
    cd "$dir"
    if [[ $pass == control ]]; then
        sed -i 's/!*\*flag$/action::types::is_default(flag)/' envelope.rs
        grep -q 'is_default(flag)' envelope.rs
    fi
    deps=../deps-remap/release/deps
    args=()
    for pair in action:node115_alt_trading_action_serialize serde:serde rmp_serde:rmp_serde; do
        libs=("$deps"/lib"${pair#*:}"-*.rlib)
        test "${#libs[@]}" = 1
        args+=(--extern "${pair%:*}=${libs[0]}")
    done
    for units in 12 16; do
        rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Clto=thin \
            -Ccodegen-units="$units" -L dependency="$deps" "${args[@]}" \
            --crate-type=staticlib envelope.rs -o probe.a
        mv probe.a "$units.a"
    done
done
