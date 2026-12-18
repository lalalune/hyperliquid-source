#!/usr/bin/env bash
set -eu
root=$PWD
out=$(realpath -m "$1")
mkdir "$out"
base=research/work-items/RE-002-node115-serde-family-b
mkdir -p "$out/$base"
ln -s "$root/src" "$out/src"
ln -s "$root/research/work-items/RE-001-node115-alt-indexmap-dupkey-visitors" "$out/research/work-items/"
cp -R "$base/harness" "$out/$base/"
if [[ ${2:-decimal} != control ]]; then
python3 - "$out/$base/harness/l/src" <<'PY'
from pathlib import Path
import sys
src = Path(sys.argv[1])
for file,ty in [('votes.rs','Un'),('content.rs','Unvalidated')]:
    p=src/file
    old='pub r: Option<'+ty+'<String>>'
    new=old.replace('String',('votes::' if file=='content.rs' else '')+'FpDecimalString')
    s=p.read_text()
    assert s.count(old)==(2 if file=="votes.rs" else 1)
    p.write_text(s.replace(old,new,1))
PY
fi
export CARGO_BUILD_JOBS=5 CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0'
modes=(rmp json)
if [[ ${2:-decimal} == text || ${2:-decimal} == cleanup ]]; then
  modes=(rmp)
cat >>"$out/$base/harness/l/src/lib.rs" <<'RS'

#[inline(never)]
pub fn read_text(d: serde::__private229::de::ContentDeserializer<'static,rmp_serde::decode::Error>)
    -> Result<String,rmp_serde::decode::Error> {
    String::deserialize(d)
}
RS
sed -i '/^fn main() {/a\    std::hint::black_box(family_b::read_text as fn(_) -> _);' "$out/$base/harness/b/src/main.rs"
fi
if [[ ${2:-decimal} == cleanup ]]; then
  sed -i '/^    #\[cfg(feature = "json")\]$/{N;/use_it::<Untagged>/s/.*\n//;}' "$out/$base/harness/l/src/content.rs"
fi
case ${2:-decimal} in
  map-8|map-12|map-14|map-20|map-24|map-28|map-32)
    modes=(json)
    export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${2#map-}
    ;;
  map-u32|map-u16|map-u8)
    modes=(json)
    sed -i "s/pub enum Twins { G(/pub enum Twins { W(Vec<${2#map-}>), G(/" "$out/$base/harness/l/src/content.rs"
    ;;
  map-borrow-u32|map-borrow-u16|map-borrow-u8)
    modes=(json)
    sed -i "s/pub enum Untagged { A(/pub enum Untagged { W(Vec<${2#map-borrow-}>), A(/" "$out/$base/harness/l/src/content.rs"
    ;;
  map-BackstopLiquidator|map-PriorityTracker|map-CloidTracker)
    modes=(json)
    sed -i "s/both::<${2#map-}>(b);//" "$out/$base/harness/l/src/exch.rs"
    ;;
  map-inline)
    modes=(json)
    export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=24
    sed -i '/^pub fn run(b:/i #[inline(always)]' "$out/$base/harness/l/src/records.rs"
    ;;
  map-extra)
    modes=(json)
    sed -i "s/pub enum Twins { G(/pub enum Twins { Gas(votes::GasAuctionChangeParams), Rate(votes::NewPriorityRateDelayParams), G(/" "$out/$base/harness/l/src/content.rs"
    ;;
  map-less)
    modes=(json)
    sed -i "s/pub enum Untagged { A(CreateVaultAction), /pub enum Untagged { /" "$out/$base/harness/l/src/content.rs"
    ;;
esac
for f in "${modes[@]}"; do
  CARGO_TARGET_DIR="$out/$f" cargo +1.95.0 rustc -p family_b_bin --bin family_b_bin -q --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path "$out/$base/harness/Cargo.toml" --features "$f,content" -- -C linker=/usr/bin/true
done
