#!/bin/bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
p=$(dirname "$0")
for mode in a b plain single; do
    out="$1/$mode"
    mkdir -p "$out"
    cp "$p/app.rs" "$out/"
    cp research/work-items/RE-001-foundation-map-promotion/jem.rs "$out/"
    flags=(--cfg wrapped --cfg split)
    case $mode in
        plain) flags=(--cfg split) ;;
        single) flags=(--cfg wrapped) ;;
    esac
    taskset -c 0-4 rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes \
        -Csymbol-mangling-version=v0 --crate-name=p --crate-type=cdylib -Clto=thin \
        -Clinker=true -Csave-temps --out-dir "$out" -Ccodegen-units=5 \
        -Cllvm-args=-inline-threshold=225 "${flags[@]}" "$out/app.rs"
done
args=(taskset -c 0-4 rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0 -Adead-code)
for mode in a b control; do
    out="$1/record/$mode"
    mkdir -p "$out"
    extra=()
    if [[ $mode == control ]]; then extra=(--cfg flat); fi
    cp "$p/record.rs" "$out/app.rs"
    cp research/work-items/RE-001-foundation-map-promotion/jem.rs "$out/"
    "${args[@]}" -Cembed-bitcode=yes --crate-type=rlib research/work-items/RE-001-foundation-record-drop/share.rs -o "$out/libshare.rlib"
    "${args[@]}" --extern share="$out/libshare.rlib" --crate-name=p --crate-type=cdylib \
        -Clto=thin -Clinker=true -Csave-temps --out-dir "$out" -Ccodegen-units=3 \
        -Cllvm-args=-import-instr-limit=10 "${extra[@]}" "$out/app.rs"
done
