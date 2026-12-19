#!/usr/bin/env bash
set -eu
here=$(dirname "$0")
out=$1
mode=${2:-both}
case "$mode" in both|drop|neither) ;; *) exit 2 ;; esac
mkdir "$out"
t=$out/harness
cp -R research/work-items/RE-010-alt-action-deserializers/harness "$t"
cp -R src/node-runtime/vendor/rmp-serde-1.3.0 "$out/rmp"
sed -i 's|../../../../src/node-runtime/vendor/rmp-serde-1.3.0|../rmp|;s|../../../../src|../../../src|g;s|../../RE-012|../../../research/work-items/RE-012|g' "$t/Cargo.toml"
sed -i 's|../../../../../src|../../../../src|' "$t/readers/Cargo.toml"
cp "$here/probe.rs" "$t/src/main.rs"
if [ "$mode" = neither ]; then
    sed -i '/black_box(wrap as fn/d' "$t/src/main.rs"
fi
sed -i '477i\    #[inline(never)]' "$out/rmp/src/decode.rs"
if [ "$mode" = both ]; then
    sed -i '448i\        std::hint::black_box(V::visit_seq::<Self> as fn(V, Self) -> Result<V::Value, Self::Error>);' "$out/rmp/src/decode.rs"
fi
export CARGO_TARGET_DIR=$PWD/$out RUSTFLAGS='-C save-temps --cap-lints=allow'
cargo +1.95.0 rustc --release --locked --offline --target x86_64-unknown-linux-gnu \
    --manifest-path "$t/Cargo.toml" --bin alt-action-harness -- -Ccodegen-units=4
