set -eu
p=research/work-items/RE-001-i3925-p01-dedup-iter-drop
s=research/work-items/RE-002-node115-alloc-p03-unit-splits
t=${1:?empty target directory}
R=$(pwd)
rustc +1.95.0 -V
mkdir -p "$t/a/b/RE-001-node115-alt-l1map-rows"
ln -s "$R/src" "$t/src"
cp -R "$s" "$t/a/b/probe"
cp -R research/work-items/RE-001-node115-alt-l1map-rows/src "$t/a/b/RE-001-node115-alt-l1map-rows/"
H=$t/a/b/probe
echo "line added to keep() of the RE-002-node115-alloc-p03-unit-splits probe:"
sed -i "s|^    nested();|    black_box(call::tree_rows::<Address, [u64; 3]> as *const ());\n    nested();|" "$H/src/lib.rs"
grep -n "tree_rows::<Address, \[u64; 3\]>" "$H/src/lib.rs"
sha256sum "$H/src/lib.rs" "$H/Cargo.lock"
(cd "$H" && CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$t/t" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps" cargo +1.95.0 build --release --locked --offline --bins > "$t/build.log" 2>&1)
python3 -B $p/packet.py --verify "$t/t/release/deps"
