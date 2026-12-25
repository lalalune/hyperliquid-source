#!/bin/bash
# MIT. Rust object probe only. The verifier runs this inside a fresh scratch directory.
set -euo pipefail
root="$1"
v="$root/src/node115-risk-spot-keyed-refresh/vendor"
cpu=$(python3 -B -c 'import os; print(min(os.sched_getaffinity(0)))')
compiler=(taskset -c "$cpu" rustc +1.95.0 --target x86_64-unknown-linux-gnu
          -Copt-level=3 -Coverflow-checks=on -Ccodegen-units=16 -L dependency=. --cap-lints allow
          --remap-path-prefix "$root"=. --remap-path-prefix "$PWD"=/build)
compile_library() {
    local name="$1" edition="$2" source="$3"
    shift 3
    "${compiler[@]}" --crate-type rlib --crate-name "$name" --edition "$edition" \
        -Clinker-plugin-lto "$source" "$@"
}
compile_library libc 2021 "$root/src/net-utils/vendor/libc-0.2.191/src/lib.rs"
jem=(--cfg 'feature="default"' --cfg 'feature="background_threads_runtime_support"' --extern libc=liblibc.rlib)
compile_library tikv_jemalloc_sys 2018 "$v"/tikv-jemalloc-sys-*/src/lib.rs --cfg prefixed "${jem[@]}"
compile_library tikv_jemallocator 2018 "$v"/tikv-jemallocator-0.6.0/src/lib.rs "${jem[@]}" \
    --extern tikv_jemalloc_sys=libtikv_jemalloc_sys.rlib
shift
compile_library mylib 2021 lib.rs "$@"
"${compiler[@]}" --edition 2021 --crate-name mybin --crate-type staticlib -Clto=thin main.rs \
    --extern mylib=libmylib.rlib --extern tikv_jemallocator=libtikv_jemallocator.rlib
