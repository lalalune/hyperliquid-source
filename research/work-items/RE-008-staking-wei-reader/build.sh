#!/bin/bash
# RE-008 #3928. Retain the CStaking reader and the StrRead quantity callbacks.
set -euo pipefail
# The eleven-unit Round and Proposal walks from RE-008-staking-epoch-drop-paths.
python3 - <<'PY' | bash -s -- "$1" rounds
from pathlib import Path

source = Path("research/work-items/RE-008-staking-cstaking-json-map/build.sh").read_text()
walk = next(line for line in source.splitlines() if "walk::<Round," in line)
source = source.replace(walk, walk + "\n" + walk.replace("Round, std::collections::BTreeSet<CSigner>", "Hash32, Proposal"))
needle = "export CARGO_TARGET_DIR="
assert source.count(needle) == 1 and "json,vote-tracker " in source
edits = r'''
sed -i '
/^macro_rules! unsigned_qty {/,/^unsigned_qty!(WeiPriv, Wei);/ {
 s/"u64", "", stringify!/"u64", EMPTY, stringify!/
 /fn expecting(/a\                        const EMPTY: \&str = "";
 /fn visit_seq/i\                    #[inline(never)]
}
s/impl DropsIoError for JsonReader/impl DropsIoError for Wei/
s/<JsonReader as DropsIoError>/<Wei as DropsIoError>/g
' "$file"
'''
source = source.replace(needle, edits+needle).replace("json,vote-tracker ", "json,vote-tracker,io-drop-value ")
print(source.replace("codegen-units=4","codegen-units=11").replace("-j1 ", "-j2 "))
PY
