#!/usr/bin/env bash
set -eu
out=$(realpath -m "$1")
w=research/work-items
p=$w/RE-009-i3910-helpers41
mkdir -p "$out"
export RAYON_NUM_THREADS=1 ALLOCATOR="$PWD/$w/RE-009-i3910-arguments-proof/allocator.rs"
rustc +1.95.0 -vV
cat > "$out/keep" <<'KEEP'
#!/usr/bin/env bash
set -eu
for o in "$@";do
    case "$o" in
        *probe.probe.*rcgu.o) cp "$o" "$DEST/";;
    esac
done
KEEP
chmod +x "$out/keep"
base=(-Copt-level=3 -Coverflow-checks=yes -Awarnings --out-dir "$out" --target x86_64-unknown-linux-gnu --remap-path-prefix="$PWD=/src" --remap-path-prefix="$out=/artifacts")
for crate in anyhow once_cell;do
    if [[ $crate == anyhow ]]; then
        opts=(--edition=2018 --cfg 'feature="std"' src/node115-base/vendor/anyhow-1.0.86/src/lib.rs)
    else
        opts=(--edition=2021 --cfg 'feature="std"' --cfg 'feature="alloc"' --cfg 'feature="race"' src/node115-db/vendor/once_cell-1.21.4/src/lib.rs)
    fi
    rustc +1.95.0 --crate-name "$crate" --crate-type rlib -Cembed-bitcode=yes -Ccodegen-units=1 "${base[@]}" "${opts[@]}"
done
for group in std16 std1 arc pair pair1 tagged; do
    export DEST="$out/$group"
    mkdir "$DEST"
    opts=(-Csymbol-mangling-version=v0 -Cllvm-args=-inline-threshold=450 -Cllvm-args=-rotation-max-header-size=2)
    cgu=16
    case "$group" in
        std*)
            source="$p/std_probe.rs"
            opts=(--extern "anyhow=$out/libanyhow.rlib" --extern "once_cell=$out/libonce_cell.rlib")
            if [[ $group == std1 ]];then cgu=1; fi;;
        arc) source="$w/RE-001-i3929-arc-byte-option/probe.rs";;
        tagged) source="$w/RE-001-i3929-tagged-stride-change/probe.rs";;
        pair*) source="$p/tag_pair.rs"; if [[ $group == pair1 ]];then cgu=1;opts=(); fi;;
    esac
    rustc +1.95.0 --edition=2021 --crate-name probe -Clto=thin -Clinker="$out/keep" -Ccodegen-units="$cgu" "${base[@]}" "${opts[@]}" "$source"
    echo "$group"
    (cd "$DEST";sha256sum *.o)
done
