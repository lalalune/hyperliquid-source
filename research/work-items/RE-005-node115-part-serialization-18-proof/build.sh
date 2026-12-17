set -e
H=research/work-items/RE-005-node115-serialization-codec-wave5/harness
D="$1"
mkdir -p "$D"
compile18() { rustc +1.95.0 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0 "$@"; }
compile18 --edition=2024 --crate-type=rlib -Cembed-bitcode=yes -Ccodegen-units=1 -o "$D/libjem_shim.rlib" $H/jem_shim.rs
compile18 --edition=2021 --crate-type=rlib --crate-name=bincode_fork -Cembed-bitcode=yes -Ccodegen-units=1 -o "$D/libbincode_fork.rlib" $H/lib_decode.rs
compile18 --edition=2021 --crate-name=l1 -Clto=thin -Ccodegen-units=16 -Csave-temps --extern jem_shim="$D/libjem_shim.rlib" --extern bincode_fork="$D/libbincode_fork.rlib" --out-dir "$D" $H/gossip_status.rs
