#!/usr/bin/env bash
# Usage: build.sh OUTPUT_DIRECTORY
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$1
flags=(+1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=true -Aunexpected_cfgs)
for kind in large small; do
    cfg=()
    if [[ $kind == small ]]; then cfg=(--cfg small_payload); fi
    rm -rf "${out:?}/$kind"
    mkdir -p "$out/$kind/objects"
    rustc "${flags[@]}" "${cfg[@]}" --crate-name root --out-dir "$out/$kind" "$here/../RE-002-node115-elf-root-lists/root.rs"
    cfg+=(--extern "root=$out/$kind/libroot.rlib")
    rustc "${flags[@]}" "${cfg[@]}" -Clto=thin -Ccodegen-units=16 --emit=obj \
        --out-dir "$out/$kind/objects" "$here/lists.rs"
    rustc "${flags[@]}" "${cfg[@]}" --test -o "$out/$kind-test" "$here/lists.rs"
done
