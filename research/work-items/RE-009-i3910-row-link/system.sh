#!/usr/bin/env bash
# Repeat only the clean native block-join side of the point-placement probe.
set -euo pipefail
root=${POINT_DEPS:?Set POINT_DEPS to the prepared point-placement output directory}
d=$(cd "$root/native-target/release/deps" && pwd)
out=${1:?supply a fresh system output directory}
mkdir -p "$out"/{clean,release/deps}
deps=()
dependencies() {
    local x f id
    local -a files
    for x in "$@"; do
        files=("$d/lib$x"-*.rlib)
        if [[ $x == serde && ${#files[@]} -gt 1 ]]; then
            for f in "${files[@]}"; do
                id=${f##*/lib}
                if python3 -B -c 'import json, sys
sys.exit("derive" not in json.loads(json.load(open(sys.argv[1]))["features"]))' \
                    "$d/../.fingerprint/${id%.rlib}/lib-serde.json"; then
                    files=("$f")
                    break
                fi
            done
        fi
        [[ ${#files[@]} == 1 && -e ${files[0]} ]]
        deps+=(--extern "$x=${files[0]}")
    done
}
flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -L "dependency=$d"
       -Cembed-bitcode=yes -Ccodegen-units=16)
dependencies alloy_consensus alloy_eips alloy_primitives alloy_serde base64 \
    node115_base node115_db node115_rocksdb_checkpoint once_cell rmp_serde serde
rustc +1.95.0 "${flags[@]}" --crate-type rlib --crate-name node115_archive_block \
    --cfg 'feature="native"' "${deps[@]}" --out-dir "$out/clean" src/node115-db/archive-block/lib.rs
deps=()
dependencies anyhow node115_db node115_rocksdb_checkpoint alloy_consensus \
    alloy_primitives tikv_jemallocator
tokio=("$root"/tokio/libtokio-*.rlib)
[[ ${#tokio[@]} == 1 && -f ${tokio[0]} ]]
deps+=(--extern "node115_archive_block=$out/clean/libnode115_archive_block.rlib" \
       --extern "tokio=${tokio[0]}")
rustc +1.95.0 "${flags[@]}" --crate-name block_join -L "dependency=$root/tokio" \
    -L "native=$root/lib" "${deps[@]}" -Csave-temps --out-dir "$out/release/deps" \
    -Clto=thin -Clink-arg=-Wl,--unresolved-symbols=ignore-all \
    research/work-items/RE-009-node115-archive-joins/probe.rs

