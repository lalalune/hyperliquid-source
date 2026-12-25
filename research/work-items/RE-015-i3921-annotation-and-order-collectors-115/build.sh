#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# build.sh OUT DEPS: compile the three probes. OUT must not exist. DEPS holds the rlibs of the locked
# tikv-jemallocator 0.6.0 build (release/deps of RE-012-info-query-cleanup-115). No LLVM option is used.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
o=${1:?output directory}
deps=$(cd "${2:?directory with the jemallocator rlibs}" && pwd)
[[ ! -e "$o" ]]
mkdir -p "$o"/{collector,reader,orders}
common=(--edition=2021 -O -C overflow-checks=yes "--remap-path-prefix=$p=probe")
je=(--extern "tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib)" -L "dependency=$deps")
# 0x2381930: two crates, ThinLTO, 16 units.
c=("${common[@]}" --out-dir "$o/collector")
rustc +1.95.0 "${c[@]}" -C codegen-units=16 --crate-type=rlib "$p/projection.rs"
rustc +1.95.0 "${c[@]}" -C codegen-units=16 -C relocation-model=pic -C lto=thin --crate-type=staticlib \
    "${je[@]}" --extern "projection=$o/collector/libprojection.rlib" "$p/collector.rs"
# 0x2cfa3f0: one object crate, two units.
rustc +1.95.0 "${common[@]}" --out-dir "$o/reader" -C relocation-model=pie -C codegen-units=2 --emit=obj "${je[@]}" "$p/reader.rs"
# 0x23477a0: rlib with three units, ThinLTO root with the default number.
c=("${common[@]}" --out-dir "$o/orders")
rustc +1.95.0 "${c[@]}" -C codegen-units=3 --crate-type=rlib "$p/orders.rs"
rustc +1.95.0 "${c[@]}" -C lto=thin --crate-type=staticlib "${je[@]}" --extern "orders=$o/orders/liborders.rlib" "$p/top.rs"
(cd "$o/collector" && ar x libcollector.a $(ar t libcollector.a | grep -E '^collector\.(collector|projection)') && rm libcollector.a ./*.rlib)
(cd "$o/orders" && ar x libtop.a $(ar t libtop.a | grep '^top\.orders') && rm libtop.a ./*.rlib)
(cd "$o" && sha256sum */*.o >objects.sha256)
