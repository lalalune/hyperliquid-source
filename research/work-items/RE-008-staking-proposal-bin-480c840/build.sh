#!/usr/bin/env bash
# RE-008 #3928. Retain the derived control, change VoteWeight and ProposalCategory in the staged crate.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$1
bash research/work-items/RE-008-staking-vote-map-bytes/build.sh "$out" proposal control
mv "$out/objects" "$out/control"
mkdir "$out/objects"
python3 - "$out/types/src/lib.rs" "$here/weight.rs" <<'PY'
from pathlib import Path
import sys
p, w = map(Path, sys.argv[1:])
before = "#[derive(De, Clone, Copy)]\npub struct VoteWeight(pub u64);"
src = p.read_text()
assert src.count('f.write_str("a map")') == 1
src = src.replace('f.write_str("a map")', 'f.write_str("a map or a sequence of tuples")')
assert src.count(before) == 1
enum = src.index("pub enum ProposalCategory")
begin = src.rindex("#[derive", 0, enum)
end = src.index("#[derive", enum)
src = src[:begin] + w.with_name("category.rs").read_text() + src[end:]
p.write_text(src.replace(before, w.read_text()))
PY
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0
cargo +1.95.0 rustc -j2 --manifest-path "$out/Cargo.toml" --offline --locked --release --quiet \
    --target-dir "$out/build" -- -Csave-temps -Clinker=true -Cllvm-args=-import-instr-evolution-factor=0.4
for f in "$out"/build/release/deps/rmp_action_readers-*.rcgu.o; do
    if [[ $f != *no-opt* ]]; then cp "$f" "$out/objects/"; fi
done
