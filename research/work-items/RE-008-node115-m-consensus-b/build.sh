set -eu
p=research/work-items/RE-008-node115-m-consensus-b
d=work/m-consensus-b
mkdir -p "$d"
compile() { rustc +1.95.0 -Awarnings -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1 -Clto=thin --out-dir "$d" "$@"; }
compile --edition=2021 --crate-type=rlib --crate-name num_traits --cfg 'feature="i128"' src/node-runtime/vendor/num-traits-0.2.19/src/lib.rs
compile --edition=2021 --crate-type=rlib --crate-name chrono --cfg 'feature="alloc"' --extern num_traits=$d/libnum_traits.rlib src/node115-base/vendor/chrono-0.4.38/src/lib.rs
compile --edition=2021 --crate-name probe --extern chrono=$d/libchrono.rlib -L dependency=$d -Csave-temps "$p/src/main.rs"
