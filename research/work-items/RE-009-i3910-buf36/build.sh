#!/usr/bin/env bash
# Generate genuine post-ThinLTO ET_REL inputs only. No program is linked or run.
set -eu
d=$1
p=$(cd "$(dirname "$0")" && pwd)
export BUF_ALLOCATOR="${BUF_ALLOCATOR:-$PWD/research/work-items/RE-009-i3910-arguments-proof/allocator.rs}"
mkdir -p "$d"
export TMPDIR="$d" RAYON_NUM_THREADS=1
rustc +1.95.0 -Vv
for tag in o2 t16 f16; do
    case "$tag" in
        o2) level=2; set -- ;;
        t16) level=3; set -- ;;
        f16) level=3; set -- --cfg with_flush ;;
    esac
    a="$d/$tag"
    mkdir "$a"
    rustc +1.95.0 --edition=2021 --target x86_64-unknown-linux-gnu -C opt-level="$level" \
      -C overflow-checks=on -C lto=thin -C save-temps -C linker=/usr/bin/true \
      -C codegen-units=16 --cfg with_jemalloc --cfg take_address "$@" \
      --out-dir "$a" "$p/probe.rs"
    find "$a" -type f ! -name '*.o' -delete
    echo "$tag"
    (cd "$a" && sha256sum *.o)
done
