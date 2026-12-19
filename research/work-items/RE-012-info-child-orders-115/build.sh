#!/usr/bin/env bash
# Reuse the two MIT child-order probes and their existing offline locks.
set -euo pipefail
d=${1:?fresh work directory}
[[ "$d" == work/* && ! -e "$d" ]]
mkdir -p "$d"
root=$PWD
vendor=/home/ubuntu/hl/code_Mainnet/z_vendor
export RUSTFLAGS="--remap-path-prefix=$root/src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0=$vendor/indexmap --remap-path-prefix=$root/src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2=$vendor/hashbrown-0.15.2"
for market in perp spot; do
    prefix=
    if [[ $market == perp ]]; then prefix=perp-; fi
    src=research/work-items/RE-006-i3915-${prefix}children
    out=$d/$market
    mkdir "$out"
    cp "$src/Cargo.lock" "$out/"
    sed -e "s|\.\./RE-004|$root/research/work-items/RE-004|" -e "s|\.\./\.\./\.\./src/|$root/src/|g" \
        "$src/Cargo.toml" >"$out/Cargo.toml"
    # Open orders uses an inline map lookup, including the one-entry path.
    sed -e "s|\.\./\.\./\.\./src/|$root/src/|" -e 's/{FastMap, spot_index}/FastMap/' \
        -e 's/spot_index(\&book.index, /book.index.get(/' "$src/state.rs" >"$out/state.rs"
    opts=(-j4 --locked --offline --manifest-path "$out/Cargo.toml" --lib)
    cargo +1.95.0 test "${opts[@]}" --target-dir "$out/tests"
    for mode in lookup alone collect; do
        flags=(-Csave-temps -Crelocation-model=pie)
        if [[ $mode == lookup ]]; then
            flags+=(-Cllvm-args=-inline-threshold=225)
        else
            flags+=(-Cllvm-args=-inline-threshold=80 -Ccodegen-units=3)
        fi
        if [[ $mode == collect ]]; then
            # Give RawVec a second layout and variable reservation count.
            cat >>"$out/state.rs" <<'RS'
#[unsafe(no_mangle)]
pub fn reserve_bytes(bytes: &mut Vec<u8>, additional: usize) {
    bytes.reserve(additional);
}
RS
        fi
        cargo +1.95.0 rustc "${opts[@]}" --release --target-dir "$out/$mode" -- "${flags[@]}"
    done
done
