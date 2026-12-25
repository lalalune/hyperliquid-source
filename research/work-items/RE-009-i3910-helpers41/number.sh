#!/usr/bin/env bash
set -eu
out=$(realpath -m "$2")
d=$(realpath "$1/release/deps")
p=research/work-items/RE-009-i3910-helpers41
w=research/work-items/RE-002-node115-rmp-serde-any-num-census
export ALLOCATOR=$PWD/research/work-items/RE-009-i3910-arguments-proof/allocator.rs
export RAYON_NUM_THREADS=1
mkdir -p "$out"
rustc +1.95.0 -vV
cat > "$out/keep" <<'KEEP'
#!/usr/bin/env bash
set -eu
for o in "$@";do
    case "$o" in
        *numbers.number.*rcgu.o) cp "$o" "$DEST/";;
    esac
done
KEEP
chmod +x "$out/keep"
flags=(-Copt-level=3 -Coverflow-checks=yes -Awarnings --edition=2021 --out-dir "$out" --target x86_64-unknown-linux-gnu --remap-path-prefix="$PWD=/src" --remap-path-prefix="$out=/artifacts" -L dependency="$d")
for n in serde rmp_serde; do
    lib=("$d"/lib"$n"-*.rlib)
    flags+=(--extern "$n=$lib")
done
for mode in mini census;do
    export DEST="$out/$mode"
    mkdir "$DEST"
    src="$p/number.rs"
    if [[ $mode == census ]]; then src="$w/harness/lib_rmp/src/lib.rs";fi
    rustc +1.95.0 --crate-name number --crate-type rlib -Cembed-bitcode=yes -Ccodegen-units=16 "${flags[@]}" "$src"
    rustc +1.95.0 --extern "number=$out/libnumber.rlib" -Clto=thin -Clinker="$out/keep" -Ccodegen-units=16 "${flags[@]}" --cfg "$mode" "$p/numbers.rs"
    echo "$mode"
    (cd "$DEST";sha256sum *.o)
done
