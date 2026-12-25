#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-i3910-thin39
out=$(realpath -m "$1")
mkdir -p "$out/objects"
export SELECTED=$out/objects TMPDIR=$out
abi=$p/adapter.rs
source=$p/probe.rs
any_cgus=16
case "${2:-primary}" in
    primary) ;;
    one) any_cgus=1 ;;
    two) any_cgus=2 ;;
    four) any_cgus=4 ;;
    noargs)
        sed '/std::env::args_os/d' "$source" >"$out/noargs.rs"
        source=$out/noargs.rs ;;
    reduced)
        sed -e '/ToSocketAddrs/d' -e '/force_capture/d' -e '/std::fs::/ { /std::fs::write/!d; }' "$source" >"$out/reduced.rs"
        source=$out/reduced.rs ;;
    *) exit 2 ;;
esac
cp "$p/collect.sh" "$out/collect.sh"
chmod +x "$out/collect.sh"
rustc +1.95.0 -vV
lib=$(rustc +1.95.0 --print target-libdir)
sha256sum "$source" "$abi" "$p/collect.sh" "$lib"/lib{core,alloc,std}-*.rlib
flags=(--remap-path-prefix="$PWD=/src" --remap-path-prefix="$out=/tmp/objects" --out-dir "$out" -C opt-level=3 -C codegen-units=16 -C overflow-checks=yes -C relocation-model=pie)
rustc +1.95.0 --edition=2021 --crate-name jem_abi --crate-type rlib -C embed-bitcode=yes "$abi" "${flags[@]}"
any=src/node115-base/vendor/anyhow-1.0.86
(cd "$any" && find src -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum)
rustc +1.95.0 --edition=2018 --crate-name anyhow --remap-path-prefix="$any=/home/ubuntu/hl/code_Mainnet/z_vendor/anyhow" --cap-lints allow --crate-type rlib -C embed-bitcode=yes --cfg std_backtrace --cfg 'feature="std"' "$any/src/lib.rs" "${flags[@]}" -C codegen-units="$any_cgus"
rustc +1.95.0 --edition=2021 --crate-name thin_readers --extern anyhow="$out/libanyhow.rlib" --extern jem_abi="$out/libjem_abi.rlib" -C lto=thin -C linker="$out/collect.sh" -C linker-flavor=gcc -C symbol-mangling-version=v0 "$source" "${flags[@]}"
cd "$SELECTED"; sha256sum *.o
