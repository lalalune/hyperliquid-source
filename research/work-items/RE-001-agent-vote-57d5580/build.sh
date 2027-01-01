#!/usr/bin/env bash
set -eu
if [ "$#" -ne 0 ]; then
    echo "usage: $0" >&2
    exit 2
fi
D=research/work-items/RE-001-node115-alt-vote-ordering
here=$(dirname "$0")
tmp=$(mktemp -d work/vote-search.XXXXXXXX)
for side in first second; do
    dir=$tmp/$side
    mkdir "$dir"
    cp "$D/src/"{action,l1_map}.rs "$dir/"
    sed 's/^mod action;/pub mod action;/' "$D/src/lib.rs" >"$dir/ordering.rs"
    cp "$here/probe.rs" "$dir/"
    (
        cd "$dir"
        flags=(--edition=2024 -C opt-level=3 -C overflow-checks=yes)
        rustc +1.95.0 "${flags[@]}" --crate-type=lib --crate-name base_types \
            "../../../$D/base-types/src/lib.rs" -o libbase_types.rlib
        rustc +1.95.0 "${flags[@]}" --crate-type=lib --crate-name vote_ordering \
            -C codegen-units=2 --extern base_types=libbase_types.rlib ordering.rs -o libvote_ordering.rlib
        rustc +1.95.0 "${flags[@]}" --crate-name round -C codegen-units=3 -C lto=thin \
            -C link-arg=-Wl,--emit-relocs -L dependency=. --extern vote_ordering=libvote_ordering.rlib \
            probe.rs -o search
    )
done
echo "$tmp"
