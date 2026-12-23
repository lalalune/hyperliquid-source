#!/usr/bin/env bash
# Keep the bucket vector cleanup as a distinct call in the typed Book destructor.
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
root=$(cd "${2:-"$packet/../../.."}" && pwd)
mkdir "${1:?new build directory}"
out=$(cd "$1" && pwd)
items=$root/research/work-items
state=$items/RE-008-fam-a-order-decoders/state
target=x86_64-unknown-linux-gnu
deps=$out/deps/$target/release/deps
libs=$out/libs
mkdir "$libs"
(cd "$root" && sha256sum -c --quiet "$packet/inputs.sha256")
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
profile() {
    local folder=$out/$1
    shift
    mkdir "$folder"
    rust --crate-type staticlib --crate-name ex --extern state="$(lookup fam_a_decode)" \
        --extern jem_abi="$libs/libjem_abi.rlib" -C lto=thin -C save-temps \
        -C debuginfo=line-tables-only -C llvm-args=-inline-threshold=380 \
        --out-dir "$folder" "$packet/probe.rs" "$@"
}
profile baseline
python3 -B "$packet/advice.py" "$out/baseline" > "$out/advice.txt"
profile retained -C llvm-args=-cgscc-inline-replay="$out/advice.txt" \
    -C llvm-args=-cgscc-inline-replay-format=Line -C llvm-args=-cgscc-inline-replay-scope=Module
