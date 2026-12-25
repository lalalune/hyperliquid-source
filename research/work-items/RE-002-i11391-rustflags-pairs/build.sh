#!/bin/bash
# Offline ThinLTO builds of the harness of RE-002-i11391-unset-codegen-units with one setting changed.
# usage: SOURCES=DIR build.sh OUT NAME ...      # NAME: a row of the table below, or "all"
# SOURCES is made by sources.py of RE-002-i11391-dependency-unit-order.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1"; out=$(cd "$1" && pwd); shift
src=$(cd "$SOURCES" && pwd); export CARGO_HOME=$out/cargo-home CARGO_INCREMENTAL=0
unset CARGO_PROFILE_RELEASE_CODEGEN_UNITS RUSTFLAGS
declare -A F=(
    [base]="" [again]=""
    [v0]="-C symbol-mangling-version=v0"
    [tokio_unstable]="--cfg tokio_unstable"
    [link_dead_code]="-C link-dead-code=yes"
    [no_redzone]="-C no-redzone=yes"
    [unwind_tables_no]="-C force-unwind-tables=no")
rustc +1.95.0 -V
for n in "$@"; do
    [ -n "${F[$n]+x}" ] || { echo "unknown $n"; exit 1; }
    [ ! -e "$out/$n" ] || { echo "$n: exists"; continue; }
    CARGO_TARGET_DIR="$out/$n" RUSTFLAGS="-C save-temps ${F[$n]}" \
        cargo +1.95.0 build -v -j "${JOBS:-4}" --release --offline --locked --manifest-path "$here/../RE-002-i11391-unset-codegen-units/harness/Cargo.toml" \
        --config 'source.crates-io.replace-with="local"' --config "source.local.directory=\"$src\"" >"$out/$n.log" 2>&1 || { tail -20 "$out/$n.log"; exit 1; }
    echo "$n: $(grep -c 'Running.*bin/rustc ' "$out/$n.log") rustc calls; $(tail -1 "$out/$n.log")"
    rm -f "$out/$n"/release/deps/*.bc
done
