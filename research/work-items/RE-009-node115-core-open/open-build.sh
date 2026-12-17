#!/usr/bin/env bash
set -euo pipefail
if [[ ${2:-} == --crate-name && ${3:-} == core_cache ]]; then
    exec "$@" -Cllvm-args=-likely-branch-weight=8192
fi
if [[ ${2:-} == --crate-name && ${3:-} == rocksdb && $OPEN_PROFILE == separate ]]; then
    # Compile from an isolated copy. No edits to Cargo's registry or the target.
    src="$CARGO_MANIFEST_DIR/src"
    dst="$CARGO_TARGET_DIR/rocksdb-0.21.0"
    mkdir -p "$dst"
    cp -R "$src" "$dst/"
    cp "$CARGO_MANIFEST_DIR/LICENSE" "$dst/"
    file="$dst/src/db.rs"
    [[ $(sha256sum < "$file" | cut -d' ' -f1) == 57960f02327e171cac428fd55bca320d4a4dcae0f7ed09b547c0735a4f3bbca7 ]]
    sed -i '/^    fn open_raw(/i\    #[inline(never)]' "$file"
    [[ $(sha256sum < "$file" | cut -d' ' -f1) == 0187dec90565d892f8b22e1d2960e00d70890d38c2188018cbe0f92d0c52473c ]]
    args=("$@")
    for i in "${!args[@]}"; do
        if [[ ${args[i]} == "$src/lib.rs" ]]; then
            args[i]="$dst/src/lib.rs"
            exec "${args[@]}" --remap-path-prefix="$dst=$CARGO_MANIFEST_DIR"
        fi
    done
    echo 'Missing rocksdb crate root' >&2
    exit 1
fi
exec "$@"
