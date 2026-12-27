set -eu
b=$1
w=$b/research/work-items/RE-012-node115-node-runtime-profiled-locks-wave34
v=$b/src/net-utils/vendor
dep(){
 name=$1; src=$2; edition=$3; shift 3
 rustup run 1.95.0 rustc --target x86_64-unknown-linux-gnu --crate-name "$name" --edition "$edition" --crate-type rlib -C opt-level=3 -C codegen-units=1 -C overflow-checks=yes -L dependency=. --cap-lints allow "$src/src/lib.rs" "$@"
}
dep cfg_if "$v/cfg-if-1.0.5" 2018
dep libc "$v/libc-0.2.191" 2021 --cfg 'feature="std"'
dep smallvec "$v/smallvec-1.16.6" 2018
dep scopeguard "$v/scopeguard-1.2.0" 2015
dep lock_api "$v/lock_api-0.4.14" 2021 --cfg 'feature="atomic_usize"' --extern scopeguard=libscopeguard.rlib
dep parking_lot_core "$v/parking_lot_core-0.9.12" 2021 --extern smallvec=libsmallvec.rlib --extern cfg_if=libcfg_if.rlib --extern libc=liblibc.rlib
dep parking_lot "$v/parking_lot-0.12.3" 2021 --extern parking_lot_core=libparking_lot_core.rlib --extern lock_api=liblock_api.rlib
dep sampler "$w/harness/sampler" 2021 --extern parking_lot=libparking_lot.rlib
dep num_traits "$b/src/node-runtime/vendor/num-traits-0.2.19" 2021
dep chrono "$b/src/node115-base/vendor/chrono-0.4.38" 2021 --extern num_traits=libnum_traits.rlib --cfg 'feature="now"' --cfg 'feature="std"' --cfg 'feature="alloc"'
j=$b/src/node115-risk-spot-keyed-refresh/vendor
dep tikv_jemalloc_sys "$j"/tikv-jemalloc-sys-*/ 2018 --cfg prefixed --extern libc=liblibc.rlib
dep tikv_jemallocator "$j/tikv-jemallocator-0.6.0" 2018 --extern libc=liblibc.rlib --extern tikv_jemalloc_sys=libtikv_jemalloc_sys.rlib
