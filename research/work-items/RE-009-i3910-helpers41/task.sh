#!/usr/bin/env bash
# Generate only unlinked post-ThinLTO code from the original #3910 layout controls.
set -euo pipefail
out=$(realpath -m "$2")
d=$(realpath "$1/release/deps")
p=research/work-items/RE-009-i3910-tokio39
ad=research/work-items/RE-009-i3910-maps36/adapter.rs
mkdir -p "$out"
export RAYON_NUM_THREADS=1
rustc +1.95.0 -vV
sha256sum "$p/model.rs" "$ad"
cat > "$out/keep" <<'KEEP'
#!/usr/bin/env bash
set -eu
for o in "$@"; do
    case "$o" in
        *probe.probe.*rcgu.o) cp "$o" "$DEST/";;
    esac
done
KEEP
chmod +x "$out/keep"
tokio=("$d"/libtokio-*.rlib)
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie --out-dir "$out"
       --remap-path-prefix="$PWD=/src" --remap-path-prefix="$out=/src/probe" -Awarnings
       --target x86_64-unknown-linux-gnu -Ccodegen-units=1)
rustc +1.95.0 --crate-name adapter --crate-type=rlib -Cembed-bitcode=yes "$ad" "${flags[@]}"
for g in niche typed buffer; do
    export DEST=$out/$g
    mkdir "$DEST"
    case $g in
      niche) opts=(--cfg typed --cfg niche) ;;
      *) opts=(--cfg "$g") ;;
    esac
    rustc +1.95.0 --crate-name probe --extern tokio="$tokio" -L dependency="$d" \
      --extern adapter="$out/libadapter.rlib" -Clto=thin -Clinker="$out/keep" \
      "$p/model.rs" "${flags[@]}" "${opts[@]}"
    echo "$g"
    (cd "$DEST";sha256sum *.o)
done
