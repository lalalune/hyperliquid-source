#!/bin/bash
set -eu
src=$(realpath "$1"); out=$2; cgus=${3:-16}; extra=${4:-}
kit=$(cd "$(dirname "$0")" && pwd)
for n in $cgus; do
  d=$out/cgu$n; rm -rf "$d"; mkdir -p "$d"
  c="+1.95.0 --edition=2021 -C opt-level=3 -C overflow-checks=yes -C codegen-units=$n --target x86_64-unknown-linux-gnu --cap-lints allow"
  (cd "$d"
  rustc $c --crate-type=rlib --crate-name=jem_abi -C embed-bitcode=yes -o libjem_abi.rlib "$kit/harness/jem_abi.rs"
  rustc $c --crate-type=rlib --crate-name=probe_lib -C embed-bitcode=yes $extra -o libprobe_lib.rlib "$src"
  rustc $c --crate-type=bin --crate-name=probe_bin -C lto=thin -C save-temps $extra --extern jem_abi=libjem_abi.rlib --extern probe_lib=libprobe_lib.rlib -o probe_bin "$kit/harness/main.rs"
  find . -name "*.bc" -delete; find . -name "*.no-opt*" -delete)
done
