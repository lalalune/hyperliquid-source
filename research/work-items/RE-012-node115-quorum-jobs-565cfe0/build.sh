set -eu
src=research/work-items/RE-012-node115-cold-quorum-closure/model
o=$1
mkdir "$o"
cp "$src/l1/src/lib.rs" "$o/l1.rs"
sed '/^pub fn entry()/,$d
     s/let quorum_hash = quorum.hash;/let mut bytes = [0; 32];\n        bytes.copy_from_slice(\&quorum.hash.0);\n        let quorum_hash = L1Hash(bytes);/' "$src/node/src/lib.rs" >"$o/node.rs"
sed 's/node::entry();/black_box(node::cold_check as *const ());/' "$src/hl/src/main.rs" >"$o/driver.rs"
node=()
driver=()
case ${2:-selected} in
    selected|warm)
        cat >>"$o/node.rs" <<'RS'
pub fn release(pool: &rayon_core::ThreadPool, value: Vec<u8>) {
    pool.install(move || drop(value))
}
RS
        sed -i '/black_box(node::cold_check/i\    black_box(node::release as *const ());' "$o/driver.rs"
        node=(-C remark=inline -C llvm-args=-inline-threshold=735 -C llvm-args=-inline-memaccess-cost=33)
        if test "${2:-selected}" = selected; then
            driver=(-C llvm-args=-inline-cold-callsite-threshold=55)
        fi;;
    single) ;;
    *) exit 2;;
esac
d=work/locks10/release/deps
r=work/ray12/release/deps
flags=(-L "dependency=$r" --remap-path-prefix="$o=inner" --edition=2024 -C opt-level=3
    -C codegen-units=4 -C overflow-checks=yes -C save-temps -C llvm-args=-threads=3 --out-dir "$o"
    -L "dependency=$d" -L "dependency=$o")
flags+=(-C symbol-mangling-version=v0)
rustc +1.95.0 --crate-name l1 --crate-type rlib -C embed-bitcode=yes "${flags[@]}" "$o/l1.rs"
rustc +1.95.0 --crate-name node "${node[@]}" --crate-type rlib -C embed-bitcode=yes "${flags[@]}" --extern "l1=$o/libl1.rlib" --extern "rayon_core=$(echo "$r"/librayon_core-*.rlib)" "$o/node.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -C lto=thin "${driver[@]}" -C linker=true --extern "l1=$o/libl1.rlib" --extern "node=$o/libnode.rlib" --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$o/driver.rs"
