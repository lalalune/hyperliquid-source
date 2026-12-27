# SPDX-License-Identifier: MIT
# Run in a fresh scratch directory. No linking, build scripts or execution.
set -eu
src=$(cd "$(dirname "$0")" && pwd)
cp "$src"/{driver,fx,hour}.rs .
rustc +1.95.0 -V
lib() {
    local name=$1 ver=$2 edition=$3
    shift 3
    local pkg=${name//_/-}; case $name in lock_api|parking_lot*) pkg=$name;; esac
    rustc +1.95.0 --target x86_64-unknown-linux-gnu --crate-name "$name" --edition="$edition" --crate-type lib --emit="${emit:-metadata,obj}" -Cembed-bitcode=no -Ccodegen-units=1 -Copt-level=3 -L dependency=. --cap-lints allow "$@" "$HOME"/.cargo/registry/src/index.crates.io-*/"$pkg-$ver"/src/lib.rs
}
emit=metadata lib libc 0.2.191 2021
emit=metadata lib cfg_if 1.0.4 2018
lib scopeguard 1.2.0 2015
lib lock_api 0.4.14 2021 --extern scopeguard=libscopeguard.rmeta --cfg 'feature="atomic_usize"'
lib smallvec 1.16.6 2018
lib parking_lot_core 0.9.12 2021 --extern libc=liblibc.rmeta --extern cfg_if=libcfg_if.rmeta --extern smallvec=libsmallvec.rmeta
lib parking_lot 0.12.3 2021 --extern lock_api=liblock_api.rmeta --extern parking_lot_core=libparking_lot_core.rmeta
lib num_traits 0.2.19 2021 --cfg 'feature="std"'
lib chrono 0.4.38 2021 --extern num_traits=libnum_traits.rmeta
rustc +1.95.0 --target x86_64-unknown-linux-gnu --edition=2024 --crate-type lib --emit=metadata,obj -Ccodegen-units=1 -Copt-level=3 -L dependency=. --extern chrono=libchrono.rmeta hour.rs
rustc +1.95.0 --target x86_64-unknown-linux-gnu --edition=2024 --crate-name site_hash --crate-type lib -Ccodegen-units=1 -Copt-level=3 --emit=metadata,obj fx.rs
build() {
rustc +1.95.0 --target x86_64-unknown-linux-gnu --edition=2024 --crate-type lib -Ccodegen-units=1 -Copt-level=3 -Coverflow-checks=yes -L dependency=. --extern chrono=libchrono.rmeta --extern parking_lot=libparking_lot.rmeta --extern site_hash=libsite_hash.rmeta --extern hour=libhour.rmeta --emit=obj driver.rs "$@"
}
for run in 1 2; do
    build -o base$run.o
    build --cfg borrow --cfg lazy -Cpasses=load-store-vectorizer -o new$run.o
done
build --cfg borrow -o borrow.o
build --cfg borrow --cfg lazy -o lazy.o
build -Cpasses=load-store-vectorizer -o vector.o
