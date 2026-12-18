set -eu
d=$1
p=research/work-items/RE-002-i3929-p01-alloy-consensus-rlp/harness
cargo +1.95.0 build --locked --offline --manifest-path "$p/Cargo.toml" --release -j3 -p nybbles --target-dir "$d"
for refs in direct one two tables; do
 mkdir -p "$d/$refs"
 rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Csave-temps -Clto=thin -L dependency="$d/release/deps" --extern nybbles=$(echo "$d"/release/deps/libnybbles-*.rlib) --cfg "$refs" "$(dirname "$0")/path.rs" -o "$d/$refs/probe"
done
