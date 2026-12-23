#!/bin/bash
set -eu
packet=$(realpath "$(dirname "$0")")
tmp=$(mktemp -d work/threadpool.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
python3 "$packet/verify.py" inputs "$tmp"
(
cd "$tmp"
export CARGO_BUILD_JOBS=2
set -e
r(){ rustc +1.95.0 -O -Coverflow-checks=yes -Ccodegen-units=1 --crate-type=rlib "$@"; }
r --crate-name libc --edition 2021 libc-0.2.191/src/lib.rs
r --crate-name num_cpus num_cpus-1.17.0/src/lib.rs --extern libc=liblibc.rlib
rustc +1.95.0 -O -Coverflow-checks=yes -Clinker-plugin-lto --crate-type rlib --crate-name threadpool lib.rs -L . --extern num_cpus=libnum_cpus.rlib
rustc +1.95.0 -O -Coverflow-checks=yes -Clto=thin -Csave-temps -L . --extern threadpool=libthreadpool.rlib main.rs -o probe
)
python3 "$packet/verify.py" extract "$tmp"
