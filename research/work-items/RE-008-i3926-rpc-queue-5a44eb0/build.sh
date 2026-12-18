#!/usr/bin/env bash
set -eu
packet=$(realpath "$(dirname "$0")")
source_dir=research/work-items/RE-008-node115-consensus-identity-batch-18/source
mkdir "$1"
# Reuse only the allocator adapter and black_box import.
sed -n '/^use std::alloc/,/^static ALLOC:/p' "$source_dir/channels.rs" | sed '/^use tokio/d' >"$1/alloc.rs"
cd "$1"
for v in probe wider escape single; do
    mkdir "$v"
    cat alloc.rs "$packet/queue.rs" > "$v/main.rs"
    case "$v" in
        wider) sed -i 's/1344/1345/' "$v/main.rs";;
        escape) sed -i '/^fn main()/a\    black_box(std::ptr::drop_in_place::<Box<Pending>> as unsafe fn(_));' "$v/main.rs";;
        single) sed -i '/(Vec<Box<Pending>>, String)/d' "$v/main.rs";;
    esac
    (cd "$v" && rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes \
        -Ccodegen-units=1 -Cpanic=unwind --emit=obj,link \
        -Clink-arg=-Wl,--unresolved-symbols=ignore-all main.rs)
done
