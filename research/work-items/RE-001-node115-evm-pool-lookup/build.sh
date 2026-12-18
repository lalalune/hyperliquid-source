set -eu
p=research/work-items/RE-001-node115-evm-pool-lookup
d=work/pool-lookup
mkdir -p "$d"
# Reuse the selector, OnceLock callbacks and variable-tag ABI control only.
{
    echo '#![allow(dead_code)]'
    echo '#[path="../../src/node115-base/src/l1_map.rs"] mod l1_map;'
    echo 'use std::sync::OnceLock;'
    sed -n '103,198p;238,$p' "$p/../RE-001-node115-abci-buffered-leaves/leaves.rs" |
        sed 's/#\[no_mangle\]/#[unsafe(no_mangle)]/'
    cat "$p/lookup.rs"
} > "$d/probe.rs"
for label in first second control; do
    set --
    if [ "$label" = control ]; then set -- --cfg inline_search; fi
    rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes --crate-type=lib \
        --crate-name lookup --emit=obj -Ccodegen-units=1 "$d/probe.rs" -o "$d/$label.o" "$@"
    nm -SC "$d/$label.o" | grep ' contains$'
done
cmp "$d/first.o" "$d/second.o"
