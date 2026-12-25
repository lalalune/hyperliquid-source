#!/usr/bin/env bash
# MIT. Reuse RE-009-i3910-twin35's locked restore-words build, never run the probe.
set -euo pipefail
d=$1
p=$(cd "$(dirname "$0")" && pwd)
deps="$d/target/release/deps"
lib=$(echo "$d"/target/release/build/tikv-jemalloc-sys-*/out/lib)
target=$2
mkdir -p "$target"
shlex=()
for file in "$deps"/shlex-*.d; do
    if grep -q '/shlex-1\.3\.0/src/lib\.rs' "$file"; then
        shlex+=("$deps/lib$(basename "$file" .d).rlib")
    fi
done
test "${#shlex[@]}" -eq 1
rustc +1.95.0 -Vv
extra=()
if [[ $3 != file ]]; then
    rustc +1.95.0 --edition=2024 --crate-type=rlib -C opt-level=3 -C codegen-units=8 \
        -C overflow-checks=yes "$p/directory.rs" --out-dir "$target"
    extra=(--extern "directory=$target/libdirectory.rlib" --cfg shared)
fi
anyhow=$(echo "$deps"/libanyhow-*.rlib)
if [[ $3 == profile ]]; then
    opts=(--crate-type=rlib -Copt-level=3 -Ccodegen-units=16 -Coverflow-checks=yes
          -Cembed-bitcode=yes --cap-lints=allow --cfg 'feature="std"' --cfg 'feature="default"'
          --out-dir "$target" "--remap-path-prefix=$4=/checkout")
    rustc +1.95.0 "${opts[@]}" --edition=2015 --crate-name shlex -Cmetadata=01a9a8c4f355cbad \
        "$4/src/node115-db/vendor/shlex-1.3.0/src/lib.rs"
    rustc +1.95.0 "${opts[@]}" --edition=2018 --crate-name anyhow -Cmetadata=4476ca55770fb53a \
        --cfg std_backtrace "$4/src/node115-base/vendor/anyhow-1.0.86/src/lib.rs"
    shlex=("$target/libshlex.rlib")
    anyhow="$target/libanyhow.rlib"
fi
rustc +1.95.0 --edition=2024 -C opt-level=3 -C codegen-units=8 -C lto=thin \
    -C overflow-checks=yes -C save-temps -L "dependency=$deps" \
    --extern anyhow="$anyhow" --extern shlex="${shlex[0]}" \
    --extern tikv_jemallocator="$(echo "$deps"/libtikv_jemallocator-*.rlib)" \
    -L "native=$lib" --cfg tikv "${extra[@]}" "$p/probe.rs" --out-dir "$target"
nm -SC "$target/probe" | grep -E 'probe::(list|debug|error|display)|drop_in_place<.*(Arc<|Options>)|anyhow::(__private::format_err|error::object_downcast)' |cut -c1-200
