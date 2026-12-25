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
        *outer.layout.*rcgu.o) cp "$o" "$DEST/" ;;
    esac
done
KEEP
chmod +x "$out/keep"
flags=(--edition=2021 --target x86_64-unknown-linux-gnu -C opt-level=3 -C overflow-checks=yes --remap-path-prefix="$PWD=/src" --remap-path-prefix="$out=/probe" -A warnings -C symbol-mangling-version=v0)
rustc +1.95.0 --crate-name adapter --crate-type rlib -C embed-bitcode=yes --out-dir "$out" "$adapter" "${flags[@]}"
for variant in 1 2 16 more1 more2 more16
do
    cgu=${variant#more}
    cfg=()
    if [[ $variant == more* ]]; then cfg=(--cfg more_context); fi
    export DEST="$out/layout-$variant"
    mkdir "$DEST"
    rustc +1.95.0 --crate-type rlib -C embed-bitcode=yes --out-dir "$out" "$p/layout.rs" "${flags[@]}" -Ccodegen-units="$cgu" "${cfg[@]}"
    rustc +1.95.0 "$p/outer.rs" --extern adapter="$out/libadapter.rlib" --extern layout="$out/liblayout.rlib" "${flags[@]}" -Clto=thin -Clinker="$out/keep" -Ccodegen-units=16 --out-dir "$out"
    echo "layout-$variant"
    (cd "$DEST"; sha256sum *.o)
done
