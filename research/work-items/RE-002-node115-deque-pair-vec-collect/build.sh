#!/bin/bash
# Compile the probe; it is never run. Usage: build.sh OUTPUT_DIRECTORY.
# The MIT ring-row probe of RE-002-node115-alloc-ring-row-units with key [u8; 20] and value L1Map<Bytes, (u64, Out)>
# (probe/row.rs), one crate, ThinLTO, 3 codegen units. OUT/objects receives the post-ThinLTO objects;
# OUT/lib receives the published alloc and core rlibs, used only to resolve callee relocations. The allocator
# externs are renamed to the jemalloc _rjem_ entry points the node calls; names do not change code bytes.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
root=$(realpath "$packet/../../..")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
template=$root/research/work-items/RE-002-node115-alloc-ring-row-units/probe.rs
rm -rf "$out/objects" "$out/src" "$out/lib"; mkdir -p "$out/objects" "$out/src" "$out/lib"
sed "s@L1_MAP@$root/src/node115-base/src/l1_map.rs@;s@= KEY;@= B<20>;@;s@= VAL;@= L1Map<Bytes, (u64, Out)>;@;s@\bmalloc(@_rjem_malloc(@g;s@\bmallocx(@_rjem_mallocx(@g;s@\bsdallocx(@_rjem_sdallocx(@g" "$template" >"$out/src/p.rs"
cat "$packet/probe/row.rs" >>"$out/src/p.rs"
rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Awarnings -Csymbol-mangling-version=v0 -Clto=thin \
    --crate-name=p --emit=obj --target=x86_64-unknown-linux-gnu -Ccodegen-units=3 --out-dir "$out/objects" "$out/src/p.rs"
sysroot=$(rustc +1.95.0 --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/lib
cp "$sysroot"/liballoc-*.rlib "$sysroot"/libcore-*.rlib "$out/lib/"
