#!/bin/bash
# Run from repository root. Inputs are local, checksum-pinned crates.io archives.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
inputs=$(realpath "$1")
(cd "$inputs" && sha256sum -c "$packet/inputs.sha256")
tmp=$(mktemp -d work/signed.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
(
cd "$tmp"
while read -r hash file; do tar xf "$inputs/$file"; done < "$packet/inputs.sha256"
cp "$packet/probe.rs" .
sed -n '1p;4,15p;35,44p;76,87p' revm-interpreter-41.0.0/src/instructions/i256.rs >sign.rs
rustc +1.95.0 -Vv
rustc +1.95.0 --edition=2021 --crate-name ruint_macro --crate-type proc-macro ruint-macro-1.2.1/src/lib.rs --extern proc_macro
for version in 1.17.2 1.18.0 1.19.0 1.20.1 1.21.1; do
    rustc +1.95.0 --edition=2024 --crate-name ruint --crate-type rlib -O "ruint-$version/src/lib.rs" --extern ruint_macro=libruint_macro.so
    for variant in pop split; do
        flags=(--edition=2021 -O -L . --extern ruint=libruint.rlib)
        if [[ $variant = split ]]; then flags+=(--cfg split); fi
        rustc +1.95.0 "${flags[@]}" --crate-type lib --emit=obj probe.rs
        rustc +1.95.0 "${flags[@]}" --test probe.rs -o test
        ./test --quiet >/dev/null
        for op in slt sgt; do
            objcopy --dump-section ".text.$op=$version-$variant-$op" probe.o
        done
        if readelf -Wr probe.o | grep -F '.rela.text.' >/dev/null; then exit 1; fi
        echo "$version $variant boundaries passed, no text relocations"
    done
    cat "$version"-{split,pop}-{slt,sgt} >"$version.bin"
    wc -c "$version"-*t
    sha256sum "$version.bin"
done
if [[ ${2:-} = --emit ]]; then cp 1.19.0.bin "$packet/bodies.bin"; fi
cmp 1.19.0.bin "$packet/bodies.bin"
for v in 1.17.2 1.18.0 1.20.1 1.21.1; do
    if cmp -s "$v.bin" 1.19.0.bin; then echo "$v identical"; else echo "$v differs"; fi
done
)
