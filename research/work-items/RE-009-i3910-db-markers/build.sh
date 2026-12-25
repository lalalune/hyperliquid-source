#!/usr/bin/env bash
# Compiler-only reconstruction. No captured artifact or runnable probe is linked.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "${1:-$here/../../..}" && pwd)
mkdir -p "$2"
obj=$(cd "$2" && pwd)
export CARGO_BUILD_JOBS=1
cd "$here"
rustc +1.95.0 -vV
src="$root/src"
ext="$src/node115-risk-spot-keyed-refresh/vendor"
d="$obj/deps"
mkdir "$d" "$obj/db" "$obj/readers"
common=(-Copt-level=3 -Coverflow-checks=yes -Cembed-bitcode=yes -L dependency="$d" --cap-lints=allow)
compile() {
    local name=$1 edition=$2 path=$3
    shift 3
    rustc +1.95.0 --edition="$edition" --crate-type=rlib --crate-name="$name" "$path/src/lib.rs" \
        "${common[@]}" -Ccodegen-units=1 -o "$d/lib$name.rlib" "$@"
}
std='feature="std"'
compile num_traits 2021 "$src/node-runtime/vendor/num-traits-0.2.19" --cfg "$std"
compile rmp 2024 "$src/node-runtime/vendor/rmp-0.8.15" --cfg "$std" --extern num_traits="$d/libnum_traits.rlib"
vendor="$src/node-runtime/vendor"
compile byteorder 2021 "$vendor/byteorder-1.5.0" --cfg "$std"
# Only the vendored serde build scripts run, to generate their private modules.
for dep in serde_core serde; do
    mkdir "$d/$dep"
    rustc +1.95.0 --edition=2021 "$vendor/$dep-1.0.229/build.rs" -o "$d/$dep/build"
    OUT_DIR="$d/$dep" RUSTC="$(rustup which --toolchain 1.95.0 rustc)" TARGET=x86_64-unknown-linux-gnu \
        CARGO_PKG_VERSION_PATCH=229 "$d/$dep/build" >"$d/$dep/cfg"
done
OUT_DIR="$d/serde_core" compile serde_core 2021 "$vendor/serde_core-1.0.229" --cfg "$std" --cfg 'feature="result"'
OUT_DIR="$d/serde" compile serde 2021 "$vendor/serde-1.0.229" --cfg "$std" --cfg if_docsrs_then_no_serde_core \
    --extern serde_core="$d/libserde_core.rlib"
compile rmp_serde 2021 "$vendor/rmp-serde-1.3.0" --extern byteorder="$d/libbyteorder.rlib" \
    --extern serde="$d/libserde.rlib" --extern rmp="$d/librmp.rlib"
compile anyhow 2018 "$src/node115-base/vendor/anyhow-1.0.86" --cfg "$std" --cfg std_backtrace
compile libc 2021 "$src/net-utils/vendor/libc-0.2.191" --cfg "$std"
compile tikv_jemalloc_sys 2018 "$ext"/tikv-jemalloc-sys-0.6.1* --extern libc="$d/liblibc.rlib" --cfg prefixed
compile tikv_jemallocator 2018 "$ext/tikv-jemallocator-0.6.0" --extern libc="$d/liblibc.rlib" --extern tikv_jemalloc_sys="$d/libtikv_jemalloc_sys.rlib"
flags=(rustc +1.95.0 --edition=2021 "${common[@]}" -Ccodegen-units=16 --extern anyhow="$d/libanyhow.rlib")
"${flags[@]}" --crate-type=rlib --crate-name=base_crate base.rs -o "$d/libbase_crate.rlib"
flags+=(--extern base_crate="$d/libbase_crate.rlib")
"${flags[@]}" --crate-type=rlib --crate-name=checkpoint checkpoint.rs -o "$d/libcheckpoint.rlib"
flags+=(-Clto=thin --emit=link -Clinker=/bin/true -Csave-temps)
"${flags[@]}" --out-dir "$obj/db" --crate-name=db_root --extern checkpoint="$d/libcheckpoint.rlib" \
    --extern tikv_jemallocator="$d/libtikv_jemallocator.rlib" retain.rs
flags+=(--crate-name=readers --extern rmp_serde="$d/librmp_serde.rlib" --extern rmp="$d/librmp.rlib")
"${flags[@]}" --out-dir "$obj/readers" readers.rs
mkdir "$obj/earlier"
"${flags[@]}" --out-dir "$obj/earlier" --cfg earlier_model readers.rs
