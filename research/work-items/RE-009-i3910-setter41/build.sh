#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-i3910-setter41
abi=research/work-items/RE-009-i3910-treemap37/adapter.rs
out=$(realpath -m "$1")
mkdir -p "$out"
export TMPDIR=$out
export RUST_LD=$(rustc +1.95.0 --print target-libdir)/../bin/gcc-ld
export ALLOCATOR=$out/allocator.o
cp "$p/linker.sh" "$out/linker.sh"
chmod +x "$out/linker.sh"
rustc +1.95.0 -vV
gcc --version | head -1
"$RUST_LD/ld.lld" --version
lib=$(rustc +1.95.0 --print target-libdir)
sha256sum "$p"/*.rs "$abi" "$p/linker.sh" "$p/allocator.c" "$lib"/lib{core,alloc,std}-*.rlib
gcc -O2 -fPIC -c "$p/allocator.c" -o "$ALLOCATOR"
flags=(--remap-path-prefix="$PWD=/src" --remap-path-prefix="$out=/tmp/objects"
       -C opt-level=3 -C codegen-units=6 -C overflow-checks=yes -C relocation-model=pie)
rustc +1.95.0 --edition=2021 --crate-name jem_abi --crate-type rlib -C embed-bitcode=yes \
    --out-dir "$out" "$abi" "${flags[@]}"
for variant in probe layout plain extra legacy; do
    export SELECTED=$out/$variant
    mkdir -p "$SELECTED"
    more=()
    case "$variant" in
        plain|extra) more+=(-C symbol-mangling-version=v0) ;;
    esac
    rustc +1.95.0 --edition=2021 --crate-name clone_maps --extern jem_abi="$out/libjem_abi.rlib" \
        -C lto=thin -C linker="$out/linker.sh" -C linker-flavor=gcc --out-dir "$out" \
        "${more[@]}" "$p/$variant.rs" "${flags[@]}"
    mv "$out/clone_maps" "$SELECTED/"
    (cd "$out" && sha256sum "$variant"/*.o "$variant/clone_maps")
done
