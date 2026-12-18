set -eu
p=$(dirname "$0")
src=research/work-items/RE-012-node115-quorum-worker-5484670
o=$1
mkdir "$o"
cp "$src/l1.rs" "$o/l1.rs"
sed 's/pub fn compute(/fn compute(/; /pub struct L1Inner/i #[repr(C)]' "$src/node.rs" >"$o/node.rs"
cat "$p/jobs.rs" >>"$o/node.rs"
sed '/black_box(node::compute/i\    black_box(node::release as *const ());
     s/node::compute/node::cold_check/' "$src/driver.rs" >"$o/driver.rs"
export RUSTC_BOOTSTRAP=1
opts=(-Zdefault-visibility=hidden)
case "$2" in
    selected) opts+=(-C llvm-args=-inline-threshold=735 -C llvm-args=-inline-memaccess-cost=33);;
    default) ;;
    *) exit 2;;
esac
d=work/locks10/release/deps
r=work/ray12/release/deps
flags=(-L "dependency=$r" --remap-path-prefix="$o=inner" --edition=2024 -C opt-level=3
    -C codegen-units=4 -C overflow-checks=yes -C save-temps -C llvm-args=-threads=3 --out-dir "$o"
    -L "dependency=$d" -L "dependency=$o")
flags+=(-C symbol-mangling-version=v0 -C codegen-units=8)
rustc +1.95.0 --crate-name l1 --crate-type rlib -C embed-bitcode=yes "${flags[@]}" "$o/l1.rs"
rustc +1.95.0 --crate-name node "${opts[@]}" --crate-type rlib -C embed-bitcode=yes "${flags[@]}" --extern "l1=$o/libl1.rlib" --extern "rayon_core=$(echo "$r"/librayon_core-*.rlib)" "$o/node.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -C lto=thin -C llvm-args=-inline-cold-callsite-threshold=55 -C linker=true --extern "l1=$o/libl1.rlib" --extern "node=$o/libnode.rlib" --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$o/driver.rs"
