#!/bin/bash
set -eu
p=$(dirname "$0")
d=work/frame-build
# Fresh offline sandboxes may not contain the locked crate cache. Reuse the
# repository's established zero-dependency jemalloc ABI shim without fetching.
deps="$d/target/release/deps"
mkdir -p "$deps"
sed -e 's/JemShim/Jemalloc/g' \
    -e 's/fn malloc(sz/fn _rjem_malloc(sz/' \
    -e 's/malloc(layout.size())/_rjem_malloc(layout.size())/' \
    research/work-items/RE-005-node115-serialization-encode-to-vec/harness/jem_shim.rs \
    >"$d/jemalloc_shim.rs"
rustc +1.95.0 --edition=2021 --crate-name=tikv_jemallocator --crate-type=rlib \
    -Copt-level=3 -Coverflow-checks=yes -Cembed-bitcode=yes \
    -o "$deps/libtikv_jemallocator.rlib" "$d/jemalloc_shim.rs"
jem=("$deps"/libtikv_jemallocator.rlib)
obj=$(mktemp -d "$d/obj.XXXXXX")
rustc +1.95.0 --version
rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Csave-temps \
    -Ldependency="$deps" --extern tikv_jemallocator="${jem[0]}" --emit=obj --out-dir "$obj" "$p/wire.rs"
python3 "$p/verify.py" "$obj" "$@"
# Only the independent Rust test executable needs a malloc implementation.
printf '%s\n' '#include <stdlib.h>' \
    'void *_rjem_malloc(size_t size) { return malloc(size); }' >"$d/malloc_link_shim.c"
cc -c "$d/malloc_link_shim.c" -o "$d/malloc_link_shim.o"
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes --test -Ldependency="$deps" \
    --extern tikv_jemallocator="${jem[0]}" -Clink-arg="$d/malloc_link_shim.o" \
    "$p/wire.rs" -o "$obj/frame-tests"
"$obj/frame-tests" --test-threads=1
echo "RE-005 #3907 offline replay complete"
