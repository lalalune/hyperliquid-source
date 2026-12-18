#!/bin/bash
set -euo pipefail
out=${1:?new object directory under work}
deps=${2:?new dependency directory under work}
test ! -e "$out" && test ! -e "$deps" || exit 2
manifest=research/work-items/RE-010-alt-action-deserializers/harness/Cargo.toml
rustc +1.95.0 --version
cargo +1.95.0 --version
sha256sum "${manifest%/*}/Cargo.lock" "${manifest%/*}/src/main.rs"
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD/src/node-runtime/vendor/serde-1.0.229=/home/ubuntu/hl/code_Mainnet/z_vendor/serde" cargo +1.95.0 build --jobs 5 \
    --target-dir "$deps" --target x86_64-unknown-linux-gnu --offline --locked --release \
    --manifest-path "$manifest" --bin alt-action-harness
h=research/work-items/RE-005-i3912-decoders-unit-layouts/harness
d=$deps/x86_64-unknown-linux-gnu/release/deps
crate=node115_alt_trading_action_deserialize
for mode in array tuple; do
    dest=$out/$mode
    mkdir -p "$dest"
    cp "$h/src/"{main,maps}.rs "$dest/"
    sed -i '/^    UserOutcome(/c\    Other(node115_alt_trading_action_deserialize::deploy::TokenSpec),
    s/{deploy::SpotDeployAction, user::UserOutcomeAction}/deploy::SpotDeployAction/' "$dest/main.rs"
    cp -r src/node115-alt-trading-action-deserialize/src "$dest/"
    sed -i '/^        RegisterHyperliquidity {/,/^        },/s/<u64>/<usize>/
        s/spec: TokenSpec/spec: Unvalidated<TokenSpec>/
        /^        \(RegisterToken2\|UserGenesis\|RegisterHyperliquidity\) {/,/^        },/ {
        /: Option</i\            #[serde(default)]
        }' "$dest/src/deploy.rs"
    if [ "$mode" = array ]; then
        sed -i 's/pub (T, T)/pub [T; 2]/' "$dest/src/outcome.rs"
    fi
    cfg=(--edition=2021 --target x86_64-unknown-linux-gnu -Ldependency="$d" -Ldependency="$deps/release/deps"
         -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=on)
    for lib in serde serde_json rmp_serde tikv_jemallocator const_hex alt_u256 bytes chrono; do
        f=("$d"/lib"$lib"-*.rlib)
        test "${#f[@]}" = 1
        cfg+=(--extern "$lib=${f[0]}")
    done
    rustc +1.95.0 "${cfg[@]}" -Ccodegen-units=16 --crate-name "$crate" --crate-type rlib "$dest/src/lib.rs" -o "$dest/lib$crate.rlib"
    rustc +1.95.0 "${cfg[@]}" --out-dir "$dest" --crate-name alt_action_harness --extern "$crate=$dest/lib$crate.rlib" \
        -Clto=thin -Csave-temps -Cllvm-args=-threads=4 -Ccodegen-units=3 "$dest/main.rs"
    nm -S -C --radix=d "$dest/alt_action_harness" | grep 'SpotDeployAction.*::visit_enum$' | cut -c1-37
done
