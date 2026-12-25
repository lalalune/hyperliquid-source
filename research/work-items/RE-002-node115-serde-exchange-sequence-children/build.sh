#!/usr/bin/env bash
# Build the unmodified decoder, then two field interpretations in separate private roots.
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
root=$(cd "${2:-"$packet/../../.."}" && pwd)
mkdir "${1:?new build directory}"
out=$(cd "$1" && pwd)
items=$root/research/work-items
evm=$items/RE-008-alt-state-type-decoders/harness/evm
state=$items/RE-008-fam-a-order-decoders/state
target=x86_64-unknown-linux-gnu
deps=$out/deps/$target/release/deps
libs=$out/libs
mkdir "$libs"
(cd "$root" && sha256sum -c --quiet "$packet/inputs.sha256")
cmp "$evm/u/src/lib.rs" "$state/u/src/lib.rs"
rustc +1.95.0 -Vv
export CARGO_TARGET_DIR="$out/deps" CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C symbol-mangling-version=v0"
cargo +1.95.0 build --offline --locked --target "$target" --release \
    --manifest-path "$state/Cargo.toml" -p fam_a_decode --no-default-features --features sizes
lookup() {
    local names=("$deps/lib$1-"*.rlib)
    test "${#names[@]}" = 1 && test -f "${names[0]}" || return 1
    printf '%s' "${names[0]}"
}
rust() {
    rustc +1.95.0 --edition=2021 --target "$target" -C symbol-mangling-version=v0 \
        -C opt-level=3 -C overflow-checks=yes -C codegen-units=16 \
        -L "dependency=$deps" -L "dependency=$out/deps/release/deps" -L "dependency=$libs" "$@"
}
rust --crate-type rlib --crate-name jem_abi -o "$libs/libjem_abi.rlib" \
    "$items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs"
rust --crate-type rlib --crate-name once_cell --cfg 'feature="std"' --cfg 'feature="alloc"' \
    --cfg 'feature="race"' -o "$libs/libonce_cell.rlib" "$root/src/node115-db/vendor/once_cell-1.21.4/src/lib.rs"
rust --crate-type rlib --crate-name alt_evm_primitives --extern serde="$(lookup serde)" \
    -o "$libs/libalt_evm_primitives.rlib" "$evm/p/src/lib.rs"
# The EVM library does not enable its optional JSON feature. Its serde, rmp and alt_u256
# instances are the state build's actual dependencies. No additional Cargo graph is assumed.
rust --crate-type rlib --crate-name alt_evm_decode \
    --extern alt_evm_primitives="$libs/libalt_evm_primitives.rlib" \
    --extern once_cell="$libs/libonce_cell.rlib" --extern serde="$(lookup serde)" \
    --extern rmp="$(lookup rmp)" --extern rmp_serde="$(lookup rmp_serde)" \
    --extern alt_u256="$(lookup alt_u256)" -o "$libs/libalt_evm_decode.rlib" "$evm/l/src/lib.rs"
state_args=()
for dep in alt_u256 bytes hashbrown indexmap rmp rmp_serde rustc_hash serde serde_json
do
    state_args+=(--extern "$dep=$(lookup "$dep")")
done
trial() {
    local dir=$out/$1
    mkdir "$dir"
    cp -r "$state/l/src" "$dir/src"
    if [ "$1" = prior ]; then
        # Retain the old wrong-extent control as it was built. A shallow checkout
        # can instead pass the pinned exchange.rs in LEGACY_EXCHANGE.
        if [ -n "${LEGACY_EXCHANGE:-}" ]; then
            cp "$LEGACY_EXCHANGE" "$dir/src/exchange.rs"
        else
            git -C "$packet" show d1f5beee7eaf5a56f2bd91792245d850b48e2afa:research/work-items/RE-008-fam-a-order-decoders/state/l/src/exchange.rs >"$dir/src/exchange.rs"
        fi
        echo "8cc4a5d16d1caf4a732f0bad5e2155bd428fccd984d1ef6415ec21d76191ed9e  $dir/src/exchange.rs" | sha256sum -c --quiet
    elif [ "$1" != layout ]; then
        sed -i -e "s/account_value: Option<Ntl>/account_value: Option<$2>/" \
            -e "s/pmi: Option<User>/pmi: Option<$3>/" \
            -e 's/pub hyper_evm: HyperEvmStandIn,/pub hyper_evm: alt_evm_decode::HyperEvm,/' \
            "$dir/src/exchange.rs"
    fi
    rust --crate-type rlib --crate-name fam_a_decode --cfg 'feature="exchange"' --cfg 'feature="sizes"' \
        --extern alt_evm_decode="$libs/libalt_evm_decode.rlib" "${state_args[@]}" \
        -o "$dir/libfam_a_decode.rlib" "$dir/src/lib.rs"
    rust --crate-type staticlib --crate-name ex --extern state="$dir/libfam_a_decode.rlib" \
        --extern rmp_serde="$(lookup rmp_serde)" --extern serde="$(lookup serde)" \
        --extern jem_abi="$libs/libjem_abi.rlib" -C lto=thin -C save-temps \
        --out-dir "$dir" "$packet/exchange.rs"
}
trial prior
trial layout
trial decoder Ntl User
trial unsigned u64 Address

# Let the compiler inline the visitor into a typed wrapper with an internal calling convention.
mkdir "$out/direct"
rust --crate-type staticlib --crate-name ex --cfg direct \
    --extern state="$out/decoder/libfam_a_decode.rlib" \
    --extern rmp_serde="$(lookup rmp_serde)" --extern serde="$(lookup serde)" \
    --extern jem_abi="$libs/libjem_abi.rlib" -C lto=thin -C save-temps \
    --out-dir "$out/direct" "$packet/exchange.rs"
