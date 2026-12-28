#!/usr/bin/env bash
# RE-001 #3906. Only the independent insert harness is compiled.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mkdir "$1"
out=$(realpath "$1")
cd "$here/../RE-001-node115-l1map-insert-rows/harness"
export CARGO_INCREMENTAL=0
rustc +1.95.0 -Vv
build_rows() {
    local dest=$1
    shift
    cargo +1.95.0 "$@" rustc --release --offline --locked --target-dir "$out/$dest" \
        -p node115_l1map_insert_rows -j4 -- -Csave-temps -Csymbol-mangling-version=v0 -Clinker=true
}
build_rows original
build_rows selected \
    --config profile.release.package.row_address_string.codegen-units=10 \
    --config profile.release.package.row_flag36.codegen-units=10 \
    --config profile.release.package.row_template.codegen-units=10 \
    --config profile.release.package.row_precompile.codegen-units=15
