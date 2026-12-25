#!/usr/bin/env bash
set -eu
p=$(cd "$(dirname "$0")" && pwd)
out=$1
mkdir "$out"
registry=("${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/itoa-1.0.11)
test "${#registry[@]}" = 1
base=${registry[0]%/*}
vendor=/home/ubuntu/hl/code_Mainnet/z_vendor
export RUSTFLAGS="--remap-path-prefix=$base/serde_json-1.0.154=$vendor/serde_json --remap-path-prefix=$base/itoa-1.0.11=$vendor/itoa"
options=(--manifest-path "$p/Cargo.toml" -j5 --offline --locked --release --target-dir "$out/deps")
cargo +1.95.0 build "${options[@]}"
d="$out/deps/release/deps"
args=()
for name in serde serde_json; do
    libs=("$d"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$name=${libs[0]}")
done
compile() {
    rustc +1.95.0 --edition=2021 --crate-name evm_send -Copt-level=3 -Coverflow-checks=y \
        -Ccodegen-units=4 -Clto=thin -Cllvm-args=-inline-threshold=225 -Csymbol-mangling-version=v0 \
        -Ldependency="$d" "${args[@]}" --remap-path-prefix="$p=evm_chain" --emit=obj "$1" --out-dir "$2"
}
compile "$p/src/main.rs" "$out"
mkdir "$out/direct"
sed 's/s.serialize_newtype_struct("Chain", \&self.0)/s.serialize_u32(self.0)/' "$p/src/main.rs" >"$out/direct/main.rs"
compile "$out/direct/main.rs" "$out/direct"
cargo +1.95.0 test "${options[@]}" -- --test-threads=1
