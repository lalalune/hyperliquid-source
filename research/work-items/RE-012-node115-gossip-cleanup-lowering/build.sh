#!/bin/bash
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
own=$(realpath "$packet/../RE-012-node115-gossip-error-ownership")
out=$(realpath -m "${1:-work/runtime-gossip-115/lowering}")
mkdir -p "$out"; cd "$out"
cp "$own"/error.rs "$own"/startup.rs .
cp "$own"/probe.toml Cargo.toml; cp "$own"/probe.lock Cargo.lock
cp "$packet"/root.rs "$packet"/rootbin.rs .
CARGO_TARGET_DIR="$out/target" cargo +1.95.0 build -j4 --locked --release -p tikv-jemallocator
D="$out/target/release"
c=$(rustup which --toolchain 1.95.0 rustc)
pd=$(dirname "$c")/../lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-profdata
j=$(ls "$D"/deps/libtikv_jemallocator-*.rlib); n=$(ls -d "$D"/build/tikv-jemalloc-sys-*/out/lib)
base=(--edition=2021 -C overflow-checks=yes -C embed-bitcode=yes)
one() {
  local name=$1 o=v/$1; shift; mkdir -p "$o"
  "$c" "${base[@]}" -C opt-level=3 "$@" --crate-type=rlib error.rs --out-dir "$o"
  "$c" "${base[@]}" -C opt-level=3 "$@" --extern "error=$o/liberror.rlib" -C lto=thin --crate-type=cdylib \
    --emit=obj,link -C save-temps --out-dir "$o" -L "dependency=$D/deps" -L "native=$n" \
    --extern "tikv_jemallocator=$j" startup.rs
}
three() {
  local name=$1 eo=$2 so=$3 ro=$4 kind=$5 lto=$6 root=$7 o=v/$1; shift 7; mkdir -p "$o"
  "$c" "${base[@]}" -C opt-level=$eo "$@" --crate-type=rlib error.rs --out-dir "$o"
  "$c" "${base[@]}" -C opt-level=$so "$@" --crate-type=rlib --crate-name startup --extern "error=$o/liberror.rlib" \
    -L "dependency=$D/deps" --extern "tikv_jemallocator=$j" startup.rs --out-dir "$o"
  "$c" "${base[@]}" -C opt-level=$ro "$@" -C lto=$lto --crate-type=$kind --emit=obj,link -C save-temps \
    --crate-name root --extern "error=$o/liberror.rlib" --extern "startup=$o/libstartup.rlib" \
    -L "dependency=$o" -L "dependency=$D/deps" -L "native=$n" $root --out-dir "$o"
}
one o3-cdylib
attr() {
  local name=$1 o=v/$1; mkdir -p "$o"
  "$c" "${base[@]}" -C opt-level=3 --crate-type=rlib error.rs --out-dir "$o"
  RUSTC_BOOTSTRAP=1 "$c" "${base[@]}" -C opt-level=3 --extern "error=$o/liberror.rlib" -C lto=thin --crate-type=cdylib \
    --emit=obj,link -C save-temps --crate-name startup --out-dir "$o" -L "dependency=$D/deps" -L "native=$n" \
    --extern "tikv_jemallocator=$j" "$2"
}
python3 - <<'PY'
import re
s = open('startup.rs').read()
k = chr(35) + '[inline(never)]'
assert s.count(k) == 1
open('startup_optsize.rs', 'w').write(chr(35) + '![feature(optimize_attribute)]' + chr(10) + s.replace(k, k + chr(10) + chr(35) + '[optimize(size)]'))
open('startup_cold.rs', 'w').write(s.replace(k, k + chr(10) + chr(35) + '[cold]'))
PY
attr attr-optimize-size startup_optsize.rs
attr attr-cold startup_cold.rs
one jump-tables-no -C jump-tables=no
one density40 -C llvm-args=-jump-table-density=40
one os-cdylib -C opt-level=s
three lib-s3 3 s 3 cdylib thin root.rs
three lib-ss 3 s s cdylib thin root.rs
three lib-zz 3 z z cdylib thin root.rs
three lib-z3 3 z 3 cdylib thin root.rs
three lib-23 3 2 3 cdylib thin root.rs
three lib-s3-bin 3 s 3 bin thin rootbin.rs
three lib-s3-fat 3 s 3 cdylib fat root.rs
RUSTC_BOOTSTRAP=1 three lib-s3-noshare 3 s 3 cdylib thin root.rs -Zshare-generics=no
RUSTC_BOOTSTRAP=1 three lib-ss-noshare 3 s s cdylib thin root.rs -Zshare-generics=no
three pgo-gen 3 3 3 bin thin rootbin.rs "-Cprofile-generate=$out/v/pgo-raw"
LLVM_PROFILE_FILE="$out/v/pgo-raw/p-%p.profraw" ./v/pgo-gen/root
"$pd" merge -o v/pgo.profdata v/pgo-raw/*.profraw
three pgo-o3 3 3 3 bin thin rootbin.rs "-Cprofile-use=$out/v/pgo.profdata"
for d in v/*/; do
  name=$(basename "$d"); [ "$name" = pgo-gen ] || [ "$name" = pgo-raw ] && continue
  for x in "$d"*.o; do
    if nm "$x" 2>/dev/null | grep " T non_validator_gossip_error" >/dev/null; then echo "$name=$out/$x"; break; fi
  done
done > objects.txt
cat objects.txt
