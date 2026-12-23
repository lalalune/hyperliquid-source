#!/usr/bin/env bash
# Use a completed, verified Exchange byte visitor build as the unchanged control.
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
root=$(cd "${3:-"$packet/../../.."}" && pwd)
control=$(cd "${1:?previous visitor build}" && pwd)
mkdir "${2:?new rebuild directory}"
out=$(cd "$2" && pwd)
items=$root/research/work-items
target=x86_64-unknown-linux-gnu
deps=$control/deps/$target/release/deps
libs=$control/libs
(cd "$root" && sha256sum -c --quiet "$packet/inputs.sha256")
(cd "$control/bits" && sha256sum -c --quiet "$packet/prior-src.sha256")
cp -r "$control/bits/src" "$out/src"
sed -i '/type Value = L1Map<K, V>;/,+1s/f.write_str("a map")/f.write_str("a map or a sequence of tuples")/' "$out/src/lib.rs"
test "$(grep -c 'a map or a sequence of tuples' "$out/src/lib.rs")" = 1
lookup() {
    local names=("$deps/lib$1-"*.rlib)
    test "${#names[@]}" = 1 && test -f "${names[0]}" || return 1
    printf '%s' "${names[0]}"
}
rust() {
    rustc +1.95.0 --edition=2021 --target "$target" -C symbol-mangling-version=v0 \
        -C opt-level=3 -C overflow-checks=yes -C codegen-units=16 \
        -L "dependency=$deps" -L "dependency=$control/deps/release/deps" -L "dependency=$libs" "$@"
}
state_args=()
for dep in alt_u256 bytes hashbrown indexmap rmp rmp_serde rustc_hash serde serde_json
do
    state_args+=(--extern "$dep=$(lookup "$dep")")
done
rust --crate-type rlib --crate-name fam_a_decode --cfg 'feature="exchange"' --cfg 'feature="sizes"' \
    --extern alt_evm_decode="$libs/libalt_evm_decode.rlib" "${state_args[@]}" \
    -o "$out/libfam_a_decode.rlib" "$out/src/lib.rs"
mkdir "$out/direct"
rust --crate-type staticlib --crate-name ex --cfg direct \
    --extern state="$out/libfam_a_decode.rlib" --extern rmp_serde="$(lookup rmp_serde)" \
    --extern serde="$(lookup serde)" --extern jem_abi="$libs/libjem_abi.rlib" \
    -C lto=thin -C relocation-model=pie -C save-temps --out-dir "$out/direct" \
    "$items/RE-002-node115-serde-exchange-sequence-children/exchange.rs"
