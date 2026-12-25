#!/usr/bin/env bash
set -eu
out=$(realpath -m "$2")
d=$(realpath "$1/release/deps")
p=research/work-items/RE-009-i3910-helpers41
export ALLOCATOR=$PWD/research/work-items/RE-009-i3910-arguments-proof/allocator.rs
export RAYON_NUM_THREADS=1
mkdir -p "$out"
rustc +1.95.0 -vV
cat > "$out/keep" <<'KEEP'
#!/usr/bin/env bash
set -eu
for o in "$@";do
    case "$o" in
        *reader.reader.*rcgu.o|*reader.types.*rcgu.o) cp "$o" "$DEST/";;
    esac
done
KEEP
chmod +x "$out/keep"
flags=(-Copt-level=3 -Coverflow-checks=yes -Awarnings --edition=2021 --out-dir "$out" --target x86_64-unknown-linux-gnu --remap-path-prefix="$PWD=/src" --remap-path-prefix="$out=/artifacts" -L dependency="$d")
for n in serde rmp_serde ruint serde_json; do
    lib=("$d"/lib"$n"-*.rlib)
    flags+=(--extern "$n=$lib")
done
for cgu in 4 1 16;do
    export DEST="$out/types-$cgu"
    mkdir "$DEST"
    rustc +1.95.0 --crate-type rlib -Cembed-bitcode=yes -Ccodegen-units="$cgu" "${flags[@]}" "$p/types.rs"
    rustc +1.95.0 --extern "types=$out/libtypes.rlib" -Clto=thin -Clinker="$out/keep" -Ccodegen-units=4 "${flags[@]}" "$p/reader.rs"
    echo "types-$cgu"
    (cd "$DEST";sha256sum *.o)
done
