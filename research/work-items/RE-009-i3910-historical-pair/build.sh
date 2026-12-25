#!/bin/bash
# MIT. Offline x86-64 Rust compiler experiment. Neither output nor node runs.
set -euo pipefail
p=research/work-items
d=$1
units=$2
mkdir "$d"
mkdir -p "$d/base/src/l1_map"
cp "$p/RE-001-foundation-entry-2dba5e0/allocator.rs" "$d/"
cp "$p/RE-001-node115-foundation-l1map-insert-calls/src/l1_map/"{entry,mod}.rs "$d/base/src/l1_map/"
(cd "$d" && python3 -B -) < "$p/RE-001-foundation-insert-2dc2a60/borrow.py"
sed 's/^fn main()/#[inline(never)] pub fn retain()/' "$p/RE-001-foundation-insert-2dc2a60/main.rs" > "$d/probe.rs"
cd "$d"
if [[ ${3:-} = inline ]]; then
    sed -i 's/^#\[inline(never)\] pub fn retain()/pub fn retain()/' probe.rs
fi
echo 'fn main() { probe::retain() }' > main.rs
flags=(--edition=2021 --target=x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes
       -Ccodegen-units="$units" -Csave-temps -Csymbol-mangling-version=v0)
rustc +1.95.0 "${flags[@]}" -Cembed-bitcode=yes --crate-type rlib probe.rs
rustc +1.95.0 "${flags[@]}" -Clto=thin -C link-arg=-Wl,--unresolved-symbols=ignore-all \
    -C link-arg=-Wl,--threads=1 --crate-name=driver --extern probe=libprobe.rlib main.rs -o driver
# The unlinked rlib's earlier probe.*.o files are a separate compilation phase.
mkdir post
mv driver.*.o post/

