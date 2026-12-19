#!/bin/bash
set -euo pipefail
p=research/work-items/RE-001-i3925-vaults-error-drop
out=$(realpath -m "${1:?fresh directory}")
for mode in drop control; do
    dest=$out/$mode/x86_64-unknown-linux-gnu/release/deps
    mkdir -p "$dest"
    opts=(-j2)
    if [ "$mode" = control ]; then opts=(-j2 --features control); fi
    CARGO_HOME="$out/$mode-home" cargo +1.95.0 build --release --offline --locked "${opts[@]}" \
        --manifest-path "$p/Cargo.toml" --target-dir "$out/$mode-build" >"$out/$mode.log" 2>&1
    lib=$out/$mode-build/release/libnode115_error_drop.a
    ar t "$lib" | grep -E '^node115_error_drop-.*\.node115_error_drop\..*\.o$' >"$out/$mode-members"
    while read -r member; do
        ar p "$lib" "$member" > "$dest/$member.rcgu.o"
    done <"$out/$mode-members"
done
