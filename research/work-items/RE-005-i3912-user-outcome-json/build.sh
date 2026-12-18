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
mkdir "$out"
n=5
h=research/work-items/RE-005-i3912-decoders-unit-layouts/harness
cp "$h/src/"{main,maps}.rs "$out/"
sed -i '/^    SpotDeploy(/d; s/{deploy::SpotDeployAction, user::UserOutcomeAction}/user::UserOutcomeAction/; /^fn m(/,/^}/d; /black_box(m as/d' "$out/main.rs"
d=$deps/x86_64-unknown-linux-gnu/release/deps
cfg=(--edition=2021 --target x86_64-unknown-linux-gnu -Ldependency="$d" -Ldependency=$deps/release/deps -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=on --out-dir "$out" -Ccodegen-units=$n)
for lib in serde node115_alt_trading_action_deserialize serde_json rmp_serde tikv_jemallocator; do
 f=("$d"/lib"$lib"-*.rlib)
 test "${#f[@]}" = 1
 cfg+=(--extern "$lib=${f[0]}")
done
rustc +1.95.0 "${cfg[@]}" --crate-name alt_action_harness -Clto=thin -Csave-temps -Cllvm-args=-threads=4 "$out/main.rs"
nm -S -C --radix=d "$out/alt_action_harness" | grep -E '(UserOutcomeAction|SpotDeployAction).*::visit_enum$' | cut -c1-37
