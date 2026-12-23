set -e
deps=${DEPS:?}/release/deps
src=${1:-state.rs}; out=${OUT:?}; rm -rf $out; mkdir -p $out
F=(--edition=2021 -O -C overflow-checks=yes --out-dir $out -L dependency=$deps)
rustc +1.95.0 ${F[@]} -C codegen-units=${CGU:-8} $XF --crate-type=rlib --crate-name state $src
rustc +1.95.0 ${F[@]} -C codegen-units=5 -C lto=thin --crate-type=staticlib --extern tikv_jemallocator=$(echo $deps/libtikv_jemallocator-*.rlib) --extern state=$out/libstate.rlib research/work-items/RE-012-i3921-clearinghouse-state-by-dex/harness/top.rs
cd $out && ar x libtop.a $(ar t libtop.a | grep '^top\.state')
