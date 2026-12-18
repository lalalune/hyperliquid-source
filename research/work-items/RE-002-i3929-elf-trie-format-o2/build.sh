set -eu
d=$1
p=research/work-items/RE-002-i3929-p01-alloy-consensus-rlp/harness
src=research/work-items/RE-002-i3929-elf-trie-format/path.rs
cargo +1.95.0 build --offline --locked -j3 -p nybbles --release --manifest-path "$p/Cargo.toml" --target-dir "$d"
for level in 2 3; do
 for case in one two; do
  mkdir -p "$d/$case$level"
  rustc +1.95.0 --edition=2021 -Copt-level=$level -Coverflow-checks=yes -Csave-temps -Clto=thin -L dependency="$d/release/deps" --extern nybbles=$(echo "$d"/release/deps/libnybbles-*.rlib) --cfg "$case" "$src" -o "$d/$case$level/probe"
 done
done
