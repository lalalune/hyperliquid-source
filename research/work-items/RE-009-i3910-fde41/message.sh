#!/usr/bin/env bash
set -euo pipefail
d=$1
p=$(cd "$(dirname "$0")" && pwd)
deps="$d/target/release/deps"
lib=$(echo "$d"/target/release/build/tikv-jemalloc-sys-*/out/lib)
target=$2
units=$3
mkdir -p "$target"
cfg=()
if [[ ${5:-base} == retain ]]; then cfg=(--cfg retain);fi
rustc +1.95.0 -Vv
rustc +1.95.0 --edition=2024 -C opt-level=3 -C codegen-units="$units" -C lto=thin \
    -C overflow-checks=yes -C save-temps "${cfg[@]}" -L "dependency=$deps" \
    --extern anyhow="$4/libanyhow.rlib" \
    --extern tikv_jemallocator="$(echo "$deps"/libtikv_jemallocator-*.rlib)" \
    -L "native=$lib" "$p/message.rs" --out-dir "$target"
nm -SC "$target/message" | grep -E 'anyhow::(__private::format_err|error::.*::(msg|construct))|core::ptr::drop_in_place<.*(MessageError|std::backtrace::Backtrace>)' |cut -c1-180
