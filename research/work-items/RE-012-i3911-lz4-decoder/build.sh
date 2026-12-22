#!/usr/bin/env bash
set -euo pipefail
base=research/work-items/RE-012-i3911-lz4-error-and-limited-display
root=${1:?fresh work/name directory}
mkdir "$root"
for side in first second; do
    d="$root/$side"
    mkdir -p "$d/src"
    cp "$base"/Cargo.{toml,lock} "$d/"
    export CARGO_TARGET_DIR="$PWD/$d/out" RUSTFLAGS=-Csave-temps
    for variant in pair triple quad; do
        units=2
        sorters='<[u64]>::sort_unstable as *const (), <[u32]>::sort_unstable as *const ()'
        if [[ $variant != pair ]]; then
            sorters+=', <[usize]>::sort_unstable as *const ()'
        fi
        if [[ $variant == quad ]]; then
            sorters+=', <[u128]>::sort_unstable as *const ()'
            units=3
        fi
        sed "/fn main() {/a\    std::hint::black_box(($sorters,));\n    std::hint::black_box(lz4_flex::block::compress_prepend_size as *const ());" \
            "$base/src/main.rs" >"$d/src/main.rs"
        mkdir "$d/$variant"
        touch "$d/mark"
        cargo +1.95.0 rustc -j4 --release --locked --offline --manifest-path "$d/Cargo.toml" -- \
            -Ccodegen-units="$units" -Clink-arg=-Wl,--emit-relocs
        cp "$CARGO_TARGET_DIR/release/lz4-error-and-limited-display-115" "$d/$variant/decoder"
        find "$CARGO_TARGET_DIR/release/deps" -name 'lz4_error*.lz4_error*.rcgu.o' -newer "$d/mark" -exec cp {} "$d/$variant/" \;
    done
done
