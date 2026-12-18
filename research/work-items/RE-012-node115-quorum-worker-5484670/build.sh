set -eu
p=$(dirname "$0")
o=$1
mkdir "$o"
d=work/locks10/release/deps
opt=()
visibility=(-Zdefault-visibility=hidden)
case "$2" in
    selected) ;;
    cold) opt=(-C llvm-args=-inline-cold-callsite-threshold=15);;
    public) visibility=(-C symbol-mangling-version=v0);;
    *) exit 2;;
esac
flags=(--edition=2024 -C opt-level=3 -C codegen-units=4 -C overflow-checks=yes
       -C save-temps -C llvm-args=-threads=3 --out-dir "$o" -L "dependency=$d" -L "dependency=$o")
rustc +1.95.0 --crate-name l1 --crate-type rlib -C embed-bitcode=yes "${flags[@]}" "$p/l1.rs"
RUSTC_BOOTSTRAP=1 rustc +1.95.0 --crate-name node --crate-type rlib "${visibility[@]}" \
    -C embed-bitcode=yes "${flags[@]}" --extern "l1=$o/libl1.rlib" "$p/node.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -C lto=thin "${opt[@]}" -C linker=true \
    --extern "l1=$o/libl1.rlib" --extern "node=$o/libnode.rlib" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$p/driver.rs"
