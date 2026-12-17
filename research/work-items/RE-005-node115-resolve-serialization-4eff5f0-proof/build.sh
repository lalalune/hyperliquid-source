set -eu
p=$(dirname "$0")
q=research/work-items/RE-005-node115-serialization-codec-wave6/harness
d=$(mktemp -d work/client115.XXXXXX)
echo "$d"
cat "$q/lib_decode.rs" "$p/arc.rs" > "$d/lib.rs"
sed -n '1,4p' "$q/commit_block_wire.rs" > "$d/node.rs"
sed -e '1,5d' -e '/^fn main()/,$d' "$q/commit_block_wire.rs" > "$d/block.rs"
echo 'pub fn release(block: std::sync::Arc<consensus::client_block::BlockWire>){drop(block)}' >> "$d/block.rs"
cat "$p/client.rs" >> "$d/node.rs"
sed 's/fn malloc(/fn _rjem_malloc(/;s/{ malloc(/{ _rjem_malloc(/' "$q/jem_shim.rs" > "$d/jem_shim.rs"
cd "$d"
r=(rustc +1.95.0 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0)
lib=(--crate-type=rlib -Cembed-bitcode=yes -Ccodegen-units=1)
q=../../$q
"${r[@]}" --edition=2024 "${lib[@]}" jem_shim.rs
r+=(--edition=2021)
"${r[@]}" "${lib[@]}" --crate-name=bincode_fork lib.rs
r+=(--extern bincode_fork=libbincode_fork.rlib)
"${r[@]}" "${lib[@]}" "$q/signed_wrap.rs"
mkdir -p out
"${r[@]}" "${lib[@]}" -Ldependency=. --extern signed_wrap=libsigned_wrap.rlib block.rs
"${r[@]}" -Ldependency=. --extern block=libblock.rlib -Clto=thin -Ccodegen-units=4 --extern jem_shim=libjem_shim.rlib --extern signed_wrap=libsigned_wrap.rlib --emit=obj --out-dir out node.rs
