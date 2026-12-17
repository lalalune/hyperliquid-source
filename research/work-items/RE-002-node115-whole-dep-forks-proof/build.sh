set -e
compile() { rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 "$@"; }
compile --crate-type=rlib --crate-name=stubs -Crelocation-model=pie stubs.rs -o libstubs.rlib
compile --crate-type=rlib --crate-name=ef_core ef_core.rs -o libef_core.rlib
for pair in 'p stubs probe' 'ef ef_core ef_main'; do set -- $pair; compile --crate-type=bin --crate-name=$1 -Clto=thin -Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all --extern $2=lib$2.rlib $3.rs -o ${1}_bin; done
