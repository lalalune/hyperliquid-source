#!/usr/bin/env bash
# From the repository root. Only authored code and vendored build scripts run.
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
root=$(pwd)
work=$(mktemp -d "${EVENT_WORK:-$root/work}/event-context.XXXXXXXX")
echo "RE-010-i3914-pair23-A-event-context"
echo "Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
rustc -Vv
rustc -V | grep -q '^rustc 1\.95\.0 (59807616e '
tiny=src/node115-l1-block-number-precompile/vendor
je=src/node115-risk-spot-keyed-refresh/vendor
cp "$packet/context.rs" "$packet/tests.rs" "$work/"
cp research/work-items/RE-001-i3914-l1-shared-rebuild-uint-triple/candidate.rs "$work/abi.rs"
export CRUNCHY_LIB_SUFFIX=/lib.rs
rustc "$tiny/crunchy-0.2.4/build.rs" -o "$work/crunchy-build"
linux=x86_64-unknown-linux-gnu
host=$(rustc -vV | awk '/^host:/ {print $2}')
dep() {
    rustc --crate-name "$1" --edition="$2" --crate-type rlib --target "$arch" \
        --out-dir "$OUT_DIR" -L dependency="$OUT_DIR" -C opt-level=3 \
        -C overflow-checks=yes --cap-lints allow "${@:3}"
}
for profile in host linux; do
    arch=$host
    if [[ $profile == linux ]]; then arch=$linux; fi
    export OUT_DIR="$work/$profile"
    mkdir "$OUT_DIR"
    "$work/crunchy-build"
    dep crunchy 2015 "$tiny/crunchy-0.2.4/src/lib.rs"
    dep tiny_keccak 2018 "$tiny/tiny-keccak-2.0.2/src/lib.rs" --cfg 'feature="keccak"' \
        --extern crunchy="$OUT_DIR/libcrunchy.rlib"
    dep node115_event_context_permutation 2021 src/node115-sponge-permutation/lib.rs
    dep node115_event_context_id 2021 src/node115-event-context-id/lib.rs \
        --extern node115_event_context_permutation="$OUT_DIR/libnode115_event_context_permutation.rlib"
    dep rustc_hash 2021 src/node115-base/vendor/rustc-hash-2.1.0/src/lib.rs
    args=(--crate-name event_context --edition=2021 --target "$arch" -L dependency="$OUT_DIR"
        -C opt-level=3 -C overflow-checks=yes -C codegen-units=1
        --extern rustc_hash="$OUT_DIR/librustc_hash.rlib"
        --extern tiny_keccak="$OUT_DIR/libtiny_keccak.rlib"
        --extern node115_event_context_id="$OUT_DIR/libnode115_event_context_id.rlib")
    if [[ $profile == host ]]; then
        dep rustc_hash_new 2021 src/node115-base/vendor/rustc-hash-2.1.1/src/lib.rs
        rustc "${args[@]}" --test --extern rustc_hash_new="$OUT_DIR/librustc_hash_new.rlib" \
            "$work/context.rs" -o "$work/tests"
        "$work/tests" --nocapture --test-threads=1 tests:: --skip abi::
        continue
    fi
    # Only Rust declarations and allocator forwarding enter the object comparison.
    # No native jemalloc or linked Linux executable is required or claimed.
    dep libc 2021 src/net-utils/vendor/libc-0.2.191/src/lib.rs
    dep tikv_jemalloc_sys 2018 "$je"/tikv-jemalloc-sys-*/src/lib.rs --cfg prefixed \
        --extern libc="$OUT_DIR/liblibc.rlib"
    dep tikv_jemallocator 2018 "$je"/tikv-jemallocator-0.6.0/src/lib.rs \
        --extern libc="$OUT_DIR/liblibc.rlib" \
        --extern tikv_jemalloc_sys="$OUT_DIR/libtikv_jemalloc_sys.rlib"
    for build in 1 2; do
        mkdir "$work/build$build"
        rustc "${args[@]}" --crate-type staticlib -C lto=thin -C incremental="$work/build$build/cache" -C save-temps=yes \
            --extern tikv_jemallocator="$OUT_DIR/libtikv_jemallocator.rlib" \
            "$work/context.rs" -o "$work/build$build/libcontext.a"
        member=$(nm -A "$work/build$build/libcontext.a" | awk '/ T event_context$/ {split($1,x,":");print x[2]}')
        test -n "$member"
        ar p "$work/build$build/libcontext.a" "$member" > "$work/build$build/context.o"
    done
done
PYTHONDONTWRITEBYTECODE=1 python3 "$packet/compare.py" "$work/build1/context.o" "$work/build2/context.o" > "$work/rebuilt.json"
cmp "$packet/records.json" "$work/rebuilt.json"
echo "Two independent codegen runs agree with the recorded comparison."
