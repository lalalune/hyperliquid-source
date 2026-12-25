#!/usr/bin/env bash
set -euo pipefail
src=$(cd "$(dirname "$0")" && pwd)
deps=$(cd "${1:?account visitor release deps}" && pwd)
vendor=$(cd src/node-runtime/vendor && pwd)
out=${2:?new output directory}
mkdir "$out"
out=$(cd "$out" && pwd)
archive() {
    local names=("$deps"/lib"$1"-*.rlib)
    test "${#names[@]}" = 1
    printf '%s\n' "${names[0]}"
}
rustc +1.95.0 -Vv
for crate in rmp rmp_serde serde num_traits byteorder tikv_jemallocator;do
    echo "$crate $(sha256sum < "$(archive "$crate")")"
done
for group in first second third; do
    mkdir "$out/$group"
    (
        cd "$out/$group"
        cp "$src/writer.rs" .
        units=16
        if test "$group" = first; then units=1; fi
        args=(--edition=2021 -Copt-level=3 -Ccodegen-units="$units" -Coverflow-checks=yes -L "dependency=$deps")
        if test "$group" = third; then
            def=(--crate-type rlib -L "dependency=$deps" -Cembed-bitcode=yes -Copt-level=3 -Ccodegen-units=16 -Coverflow-checks=yes)
            rustc +1.95.0 --crate-name rmp --edition=2024 "${def[@]}" --cfg 'feature="std"' \
                --extern "num_traits=$(archive num_traits)" "$vendor/rmp-0.8.15/src/lib.rs" -o librmp.rlib
            rustc +1.95.0 --crate-name rmp_serde --edition=2021 "${def[@]}" \
                --extern "byteorder=$(archive byteorder)" --extern "rmp=$PWD/librmp.rlib" \
                --extern "serde=$(archive serde)" "$vendor/rmp-serde-1.3.0/src/lib.rs" -o librmp_serde.rlib
            printf '\n#[global_allocator]\nstatic GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;\n' >> writer.rs
            args+=(--extern "tikv_jemallocator=$(archive tikv_jemallocator)" --extern rmp=$PWD/librmp.rlib \
                  --extern rmp_serde=$PWD/librmp_serde.rlib --extern "serde=$(archive serde)" -Clinker=/usr/bin/true)
        else
            for crate in rmp rmp_serde serde;do args+=(--extern "$crate=$(archive "$crate")"); done
        fi
        rustc +1.95.0 "${args[@]}" -Clto=thin -Csave-temps -o writer writer.rs
        nm -S writer.writer*.o | grep -E ' [tT] .*(write_bin_len|borrowed|owned|serialize_bytes)'
        # Keep the probe objects until capture, discard only this run's temporary outputs.
        find . -maxdepth 1 -type f \( -name '*.bc' -o -name '*.o' ! -name 'writer.writer*.o' \) -delete
    )
done
python3 -B "$src/writer-capture.py" "$out/first" "$out/second" "$out/third" > "$out/writer.json"
sha256sum < "$out/writer.json"
