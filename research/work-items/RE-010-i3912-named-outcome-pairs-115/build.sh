#!/bin/bash
set -euo pipefail
w=$1
test ! -e "$w"
mkdir -p "$w"
d=research/work-items/RE-010-alt-action-deserializers/harness
export CARGO_HOME="$PWD/$w/empty" CARGO_BUILD_JOBS=2 RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=5 CARGO_TARGET_DIR="$PWD/$w/deps"
export RUSTC="$(rustup which --toolchain 1.95.0 rustc)"
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$d/Cargo.toml" --bin alt-action-harness \
    --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-link-lib=["c"]' \
    --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' \
    -- -Clinker=true
base=$CARGO_TARGET_DIR
d=$base/x86_64-unknown-linux-gnu/release/deps
flags=(--target x86_64-unknown-linux-gnu --edition 2021 -Copt-level=3 -Coverflow-checks=on -Clto=thin -Csave-temps -Clinker=true "-Ldependency=$d" "-Ldependency=$base/release/deps")
for lib in serde rmp_serde tikv_jemallocator; do
    files=("$d/lib$lib-"*.rlib)
    test "${#files[@]}" = 1
    flags+=(--extern "$lib=${files[0]}")
done
mkdir -p "$w"/{pair,double}
cp research/work-items/RE-010-dex-named-outcomes/questions.rs "$w/pair/model.rs"
cat >> "$w/pair/model.rs" <<'RS'
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() { exercise_all(&[]); }
RS
sed 's/Vec<Pair>/Vec<(Pair, Pair)>/g' "$w/pair/model.rs" > "$w/double/model.rs"
for m in pair double; do
    "$RUSTC" "${flags[@]}" -Ccodegen-units=16 --crate-name pairs --out-dir "$w/$m" "$w/$m/model.rs"
done
