#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
s=research/work-items/RE-005-node115-serialization
h=$s-codec-wave5/harness
w=work/r2ce
prev=research/work-items/RE-005-node115-whole-serialization-proof
mkdir -p "$w/src"
cp "$prev/deps.lock" "$w/Cargo.lock"
cat >"$w/Cargo.toml" <<'TOML'
[workspace]
[package]
name="wire"
version="0.1.0"
edition="2021"
[dependencies]
tikv-jemallocator="=0.6.0"
[profile.release]
lto="thin"
overflow-checks=true
TOML
echo 'fn main() {}' >"$w/src/main.rs"
cargo +1.95.0 build --offline --locked --release -j2 --manifest-path "$w/Cargo.toml" --target-dir "$w/target"
deps="$w/target/release/deps"
jem=("$deps"/libtikv_jemallocator-*.rlib)
test "${#jem[@]}" = 1
r=(rustc +1.95.0 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0)
python3 "$p/codec.py" "$w/lib.rs"
"${r[@]}" --edition=2021 --crate-type=rlib --crate-name=bincode_fork -Cembed-bitcode=yes -Ccodegen-units=4 -o $w/libbincode_fork.rlib $w/lib.rs
sed -n '/^pub mod types/,/^fn main/{ /^fn main/!p; }' $s-u8x2048-inline-usize-pair-decode/harness/app/src/main.rs >$w/record.rs
sed -n '/^pub enum AbciStreamGreeting/,$p' $h/abci_greeting.rs >$w/outer.rs
cat $w/record.rs $p/hash.rs $w/outer.rs >$w/main.rs
obj=$(mktemp -d "$w/objects.XXXXXX")
externs=(--extern bincode_fork="$w/libbincode_fork.rlib" -Ldependency="$deps" --extern tikv_jemallocator="${jem[0]}")
rustc +1.95.0 -V
python3 -c "import capstone, elftools, platform; print(platform.system(), platform.machine(), platform.python_version(), capstone.__version__, elftools.__version__)"
sha256sum "$w/main.rs" "$w/lib.rs" "$w/Cargo.lock"
"${r[@]}" --edition=2021 --crate-name=l1 -Clto=thin -Ccodegen-units=16 -Csave-temps "${externs[@]}" --out-dir "$obj" "$w/main.rs"
cat "$w/main.rs" >"$w/test.rs"
echo 'mod cases {' >>"$w/test.rs"
cat "$p/tests.rs" >>"$w/test.rs"
echo '}' >>"$w/test.rs"
"${r[@]}" --edition=2021 --test "${externs[@]}" "$w/test.rs" -o "$obj/cases"
"$obj/cases" --test-threads=1 --nocapture
python3 "$p/verify.py" "$obj" >"$obj/result.json"
cmp "$obj/result.json" "$p/result.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
