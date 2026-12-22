set -eu
p=research/work-items/RE-001-node115-m-foundation-b
rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units=1 -Csave-temps -Csymbol-mangling-version=v0 -Clink-arg=-Wl,--emit-relocs "$p/probe.rs" --out-dir "$1"
