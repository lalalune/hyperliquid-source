#!/usr/bin/env bash
# Use only the existing locked Tokio graph. Neither the probe driver nor the target runs.
set -euo pipefail
p=research/work-items/RE-009-node115-i3923-step2-b
w=work/i3923-step2-b
base=research/work-items/RE-001-node115-foundation-blocking
mkdir -p "$w"
export TMPDIR="$PWD/$w" CARGO_NET_OFFLINE=true RUSTUP_NO_UPDATE_CHECK=1
export PYTHONDONTWRITEBYTECODE=1 CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 CARGO_INCREMENTAL=0
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
echo "RE-009 #3923 step2-b offline Linux x86-64"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -V
nm --version | sed -n '1p'
rustfmt +1.95.0 --edition 2024 --check "$p"/{checkpoint,driver}.rs
sha256sum artifacts/node/115/hl-node "$base"/{Cargo.lock,Cargo.toml,lib.rs} \
    src/node115-base/src/blocking.rs src/node115-abci-blake3/src/lib.rs \
    src/node115-abci/src/abci_hash.rs "$p"/*.rs
python3 -B "$p/cache.py" "$w/home" "$base/Cargo.lock"
export CARGO_HOME="$PWD/$w/home"
export LINKED_SOURCE="$PWD/$w/linked.rs"
sed -n '/^pub fn compute_linked_l1_digest(/,/^}/p' src/node115-abci/src/abci_hash.rs > "$LINKED_SOURCE"
sha256sum "$w/linked.rs"
common=(--edition=2024 --target=x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes -Cllvm-args=-threads=1)
for rep in first second; do
    echo "Serial offline build $rep"
    out="$w/$rep"
    mkdir -p "$out"
    export CARGO_TARGET_DIR="$PWD/$out/deps"
    cargo +1.95.0 build --manifest-path "$base/Cargo.toml" --frozen --offline --release -j1
    d="$out/deps/release/deps"
    tokio=("$d"/libtokio-*.rlib)
    [[ ${#tokio[@]} == 1 && -f ${tokio[0]} ]]
    rustc +1.95.0 "${common[@]}" --crate-name node115_abci_blake3 --crate-type rlib \
        -Cembed-bitcode=yes --out-dir "$out" src/node115-abci-blake3/src/lib.rs
    flags=("${common[@]}" -Ccodegen-units=3 -L "dependency=$out" -L "dependency=$d")
    deps=(--extern "tokio=${tokio[0]}" --extern "node115_abci_blake3=$out/libnode115_abci_blake3.rlib")
    adapter=("${flags[@]}" "${deps[@]}" --crate-name adapter --crate-type rlib -Cembed-bitcode=yes
             -Crelocation-model=pic -Clto=off --out-dir "$out" "$p/checkpoint.rs")
    rustc +1.95.0 "${adapter[@]}"
    queue=$(nm -g --defined-only "$out/libadapter.rlib" 2>/dev/null | awk '/21push_back_or_overflow17h/ {print $3}')
    [[ "$queue" == _ZN5tokio*21push_back_or_overflow17h*E && "$queue" != *$'\n'* ]]
    echo "Inlining $queue"
    rustc +1.95.0 "${adapter[@]}" "-Cllvm-args=-force-attribute=$queue:alwaysinline"
    rustc +1.95.0 "${flags[@]}" --crate-name driver -Csave-temps -Clto=thin \
        -Cllvm-args=-inline-threshold=120 --extern "adapter=$out/libadapter.rlib" \
        --out-dir "$out" "$p/driver.rs"
    if [[ $rep == first ]]; then
        rustc +1.95.0 "${flags[@]}" "${deps[@]}" --test "$p/checkpoint.rs" -o "$out/checks"
        "$out/checks" --test-threads=1
    fi
done
python3 -B "$p/verify.py" "$@"
