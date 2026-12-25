#!/bin/sh
set -eu
work=$(cd "$1" && pwd)
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR="$work/target"
export LIBCLANG_PATH="${LIBCLANG_PATH:-/usr/lib/llvm-18/lib}"
export RUSTFLAGS="-C link-arg=-Wl,--emit-relocs -C link-arg=-Wl,--unresolved-symbols=ignore-all"
cd "$work/research/work-items/RE-015-node115-evm-db-table-helpers/harness"
for count in base 8 24 ; do
    if test "$count" != base; then
        cargo +1.95.0 rustc --release --offline --locked -j1 --bin evm_db_table_helpers -- \
            -C save-temps -C link-arg="-Wl,-Map,$work/link.map" -C link-arg=-Wl,--threads=1 -C codegen-units="$count"
    fi
    mkdir -p "$work/$count"
    cp "$work/link.map" "$work/$count/link.map"
    cp "$work/target/release/evm_db_table_helpers" "$work/$count/linked"
    for obj in "$work"/target/release/deps/*.evm_db_table_helpers.*rcgu.o ; do
        if grep -a -Fq '.text._ZN20evm_db_table_helpers6decode' "$obj" && grep -Fq "$(basename "$obj"):(.text._ZN20evm_db_table_helpers6decode" "$work/link.map"; then
            cp "$obj" "$work/$count/"
            sha256sum "$obj" | cut -c1-64
        fi
    done
done
