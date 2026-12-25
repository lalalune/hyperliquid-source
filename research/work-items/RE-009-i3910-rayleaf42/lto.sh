#!/usr/bin/env bash
set -euo pipefail
d=$(realpath "$1")
out=$(realpath -m "$2")
mkdir "$out"
p=research/work-items/RE-009-i3910-rayleaf42
export RAYON_NUM_THREADS=1
cat >"$out/keep" <<'KEEP'
#!/usr/bin/env bash
set -euo pipefail
for file; do
    case "$file" in
        *constructor_main.constructor_main.*rcgu.o) cp "$file" "$DEST";;
    esac
done
KEEP
chmod +x "$out/keep"
export DEST="$out/saved"
mkdir "$DEST"
b=$d/blake3/release
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Awarnings -Csymbol-mangling-version=v0 \
       -Clto=thin -Ccodegen-units=16 --remap-path-prefix="$PWD=/src" -Clinker="$out/keep" \
       -L "dependency=$b/deps" --extern "blake3=$b/libblake3.rlib" --out-dir "$out" "$p/constructor_main.rs"
(cd "$DEST";sha256sum *.o)
