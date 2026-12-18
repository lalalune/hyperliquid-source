#!/bin/bash
set -euo pipefail
# Reuse the round probe's locked allocator and its Rust crate partition.
src=research/work-items/RE-001-round-22bc500
dir=$(mktemp -d work/borrowed-sets.XXXXXXXX)
echo "$dir"
if [ $# = 0 ]; then
    deps=$(bash research/work-items/RE-001-agent-expiry-3be8660/build.sh)
else
    deps=$1
fi
for kind in narrow wide; do
    mkdir "$dir/$kind"
    cp "$src/build.sh" "$dir/$kind/"
    if [ "$kind" = narrow ]; then
        cp "$src/probe.rs" "$dir/$kind/"
    else
        sed 's/MemberBag = L1Map<Address, ()>/MemberBag = L1Map<Address, [u64; 9]>/' \
            "$src/probe.rs" >"$dir/$kind/probe.rs"
        echo 'const _: () = assert!(size_of::<(Address, [u64; 9])>() == 96);' >>"$dir/$kind/probe.rs"
    fi
    bash "$dir/$kind/build.sh" "$deps" >"$dir/$kind/root"
done
