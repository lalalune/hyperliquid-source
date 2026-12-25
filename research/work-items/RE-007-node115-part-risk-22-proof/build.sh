set -e
R='rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Cembed-bitcode=yes'
$R --crate-name ob_jem --crate-type=rlib -Crelocation-model=pie -Ccodegen-units=1 ../../research/work-items/RE-006-node115-orderbook-fde-rebuild/lib_jem.rs
echo 'fn main(){std::hint::black_box(ob_jem::KEEP);}' >main.rs
$R --crate-type=bin --extern ob_jem=libob_jem.rlib -Ldependency=. -Clto=thin -Ccodegen-units=2 -Csave-temps --emit=obj,link -Clink-arg=-Wl,--unresolved-symbols=ignore-all main.rs
