#!/usr/bin/env bash
# Compile-only variant of the same locked writer. Never run either binary.
set -eu
p=research/work-items/RE-012-i3911-writer-drain
for d in work/flush-a work/flush-b; do
    mkdir -p "$d/src" "$d/location/src"
    cp "$p/Cargo.lock" "$d/"
    cp "$p/src/main.rs" "$d/src/"
    cp "$p/location/Cargo.toml" "$d/location/"
    sed 's|../../../src/|../../src/|g;s/codegen-units = 16/codegen-units = 7/' "$p/Cargo.toml" > "$d/Cargo.toml"
    sed 's|../../../RE-012-i3911-delay-table|../../../../research/work-items/RE-012-i3911-delay-table|' \
        "$p/location/src/lib.rs" > "$d/location/src/lib.rs"
    sed '/^pub fn retain() {/a\    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
' "$p/src/lib.rs" > "$d/src/lib.rs"
    CARGO_TARGET_DIR="$PWD/$d/target" cargo +1.95.0 rustc --bin report-rows -j 2 \
        --offline --locked --release --manifest-path "$d/Cargo.toml" -- -C link-arg=-Wl,--emit-relocs
done
