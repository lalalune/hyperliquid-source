#!/usr/bin/env bash
set -euo pipefail
out=$(realpath -m "$1")
p=research/work-items/RE-009-i3910-sys40
adapter=research/work-items/RE-009-i3910-maps36/adapter.rs
export RAYON_NUM_THREADS=1
mkdir -p "$out"
rustc +1.95.0 -vV
cat > "$out/keep" <<'KEEP'
#!/usr/bin/env bash
set -eu
for o in "$@"; do
    case "$o" in
        *sys40.sys40.*rcgu.o|*probe.probe.*rcgu.o|*focused.focused.*rcgu.o)
            cp "$o" "$DEST/" ;;
    esac
done
KEEP
chmod +x "$out/keep"
flags=(--edition=2021 --target x86_64-unknown-linux-gnu -C opt-level=3 -C overflow-checks=yes --remap-path-prefix="$PWD=/src" --remap-path-prefix="$out=/probe" -A warnings)
rustc +1.95.0 --crate-name adapter --crate-type rlib -C embed-bitcode=yes --out-dir "$out" "$adapter" "${flags[@]}"
for h in sys40 writer focused
do
    export DEST="$out/obj-$h"
    mkdir "$DEST"
    lnflags=(-C lto=thin -C linker="$out/keep" -C codegen-units=16 --out-dir "$out")
    case "$h" in
      writer)
        BUF_ALLOCATOR="$PWD/research/work-items/RE-009-i3910-arguments-proof/allocator.rs" \
        rustc +1.95.0 research/work-items/RE-009-i3910-buf36/probe.rs --cfg with_jemalloc --cfg take_address "${flags[@]}" "${lnflags[@]}"
        ;;
      *)
        rustc +1.95.0 "$p/$h.rs" --extern adapter="$out/libadapter.rlib" "${flags[@]}" "${lnflags[@]}"
        ;;
    esac
    echo "$h"
    (cd "$DEST"; sha256sum *.o)
done
