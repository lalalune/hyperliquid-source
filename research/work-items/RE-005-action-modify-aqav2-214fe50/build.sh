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
export CARGO_BUILD_JOBS=5 CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0'
modes=(rmp json)
sed -i "s/pub enum VoteGlobal { G(/pub enum VoteGlobal { YY(Option<votes::ValidatorL1VoteAction>), G(/" "$out/$base/harness/l/src/content.rs"
case ${2:-strict} in
  strict) ;;
  integer)
    modes=(rmp)
    sed -i 's/pub enum VoteGlobal { YY(/pub enum VoteGlobal { N(usize), YY(/' "$out/$base/harness/l/src/content.rs"
    ;;
  permissive)
    sed -i '/pub enum ValidatorL1VoteAction {/s/, deny_unknown_fields//' "$out/$base/harness/l/src/votes.rs"
    ;;
  index)
    modes=(rmp)
cat >>"$out/$base/harness/l/src/lib.rs" <<'RS'

#[inline(never)]
pub fn read_index(d: serde::__private229::de::ContentDeserializer<'static,rmp_serde::decode::Error>)
    -> Result<usize,rmp_serde::decode::Error> {
    usize::deserialize(d)
}
RS
sed -i '/^fn main() {/a\    std::hint::black_box(family_b::read_index as fn(_) -> _);' "$out/$base/harness/b/src/main.rs"
    ;;
  *) exit 2 ;;
esac
for f in "${modes[@]}"; do
  CARGO_TARGET_DIR="$out/$f" cargo +1.95.0 rustc -p family_b_bin --bin family_b_bin -q --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path "$out/$base/harness/Cargo.toml" --features "$f,content" -- -C linker=/usr/bin/true
done
