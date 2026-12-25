#!/usr/bin/env bash
# $1 contains the locked build from deps.sh, $2 names the configuration, $3 is a new directory.
set -euo pipefail
d=$(realpath "$1/release/deps")
mode=$2
out=$(realpath -m "$3")
p=research/work-items/RE-009-i3910-tokio39
asm=research/work-items/RE-009-node115-archive-poll-drop/harness/src
ad=research/work-items/RE-009-i3910-maps36/adapter.rs
mkdir -p "$out"
cp "$p/probe.rs" "$asm"/{evm,row}.rs "$out/"
sed -n '/^fn users()/,/^}/p' "$asm/main.rs" > "$out/users.rs"
sha256sum "$p/probe.rs" "$p/model.rs" "$ad" "$asm"/*.rs
flags=(-Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie --out-dir "$out" --remap-path-prefix="$PWD=/src" --remap-path-prefix="$out=/src/probe" -Awarnings)
rlib() {
    local name=$1 version=$2 path=$3
    shift 3
    rustc +1.95.0 --crate-name "$name" --edition="$version" --crate-type=rlib -Cembed-bitcode=yes \
      -Ccodegen-units=1 "$path" "${flags[@]}" "$@"
}
rlib adapter 2021 "$ad"
rlib anyhow 2018 src/node115-base/vendor/anyhow-1.0.86/src/lib.rs --cfg 'feature="std"'
rlib bytes 2021 src/node115-l1-block-number-precompile/vendor/bytes-1.11.1/src/lib.rs --cfg 'feature="std"'
rlib once_cell 2021 src/node115-db/vendor/once_cell-1.21.4/src/lib.rs --cfg 'feature="std"' --cfg 'feature="alloc"' --cfg 'feature="race"'
extra=()
case "$mode" in
  poll) units=8 ;;
  2) units=2; extra+=(--cfg worker) ;;
  1-215) units=1; extra+=(--cfg worker -Cllvm-args=-inline-threshold=215) ;;
  niche1|typed1|buffer1)
    units=1
    cp "$p/model.rs" "$out/probe.rs"
    if [[ "$mode" == buffer1 ]]; then
      extra+=(--cfg buffer)
    else
      extra+=(--cfg typed)
      if [[ "$mode" == niche1 ]]; then extra+=(--cfg niche); fi
    fi ;;
  *) exit 1 ;;
esac
tokio=("$d"/libtokio-*.rlib)
rustc +1.95.0 -vV
rustc +1.95.0 --edition=2021 --crate-name probe --extern tokio="$tokio" -L dependency="$d" \
  --extern adapter="$out/libadapter.rlib" --extern anyhow="$out/libanyhow.rlib" \
  --extern bytes="$out/libbytes.rlib" --extern once_cell="$out/libonce_cell.rlib" \
  -Clto=thin -Clinker=true -Csave-temps -Ccodegen-units="$units" "$out/probe.rs" "${flags[@]}" "${extra[@]}"
(cd "$out";sha256sum *.rs probe.probe.*.rcgu.o)
