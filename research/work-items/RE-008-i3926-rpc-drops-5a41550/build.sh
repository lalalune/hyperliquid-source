#!/usr/bin/env bash
set -eu
packet=$(realpath "$(dirname "$0")")
source_dir=research/work-items/RE-008-node115-consensus-identity-batch-18/source
mkdir "$1"
# Reuse only the allocator adapter and black_box import.
sed -n '/^use std::alloc/,/^static ALLOC:/p' "$source_dir/channels.rs" | sed '/^use tokio/d' >"$1/alloc.rs"
cd "$1"
for v in probe default longer single; do
    mkdir "$v"
    cat "$packet/futures.rs" alloc.rs > "$v/main.rs"
    if test "$v" = single; then
        sed -i '/keep((stage(4)/d' "$v/main.rs"
    fi
    flags=()
    if test "$v" != default; then
        flags=(-Cllvm-args=-inline-threshold=500)
    fi
    if test "$v" = longer; then
        sed -i 's/0u8; 9/0u8; 10/' "$v/main.rs"
    fi
    (cd "$v" && rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes \
        -Ccodegen-units=1 -Cpanic=unwind "${flags[@]}" --emit=obj,link \
        -Clink-arg=-Wl,--unresolved-symbols=ignore-all main.rs)
done
