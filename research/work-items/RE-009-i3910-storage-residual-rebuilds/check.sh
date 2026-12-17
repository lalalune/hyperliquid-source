#!/usr/bin/env bash
set -euo pipefail
y=research/work-items/RE-009-i3910-storage-residual-rebuilds
mkdir -p work
t=${1:-$(mktemp -d "$PWD/work/resid-census.XXXXXXXX")}
echo "$ sha256sum artifacts/node/115/hl-node"
sha256sum artifacts/node/115/hl-node
echo "$ rustc +1.95.0 --version"
rustc +1.95.0 --version
echo "$ (cd $y/harness) CARGO_TARGET_DIR=<fresh> RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked"
(cd "$y/harness" && CARGO_TARGET_DIR="$t" RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked 2>&1 | tail -1)
echo "$ python3 $y/census.py --generate <fresh>/release/deps"
python3 -B "$y/census.py" --generate "$t/release/deps"
echo "$ python3 $y/census.py --verify"
python3 -B "$y/census.py" --verify
echo "$ per-window records (start, end, bytes, raw_equal_bytes, locations, symbol)"
python3 -B - "$y/census.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
for r in d["records"]:
    print(hex(r["start"]), hex(r["end"]), r["bytes"], r["raw_equal_bytes"], ",".join(r["locations"]) or "-", r["source_symbol"])
PY
echo "$ binding destinations resolved through .rela.dyn GOT slots to registered labels"
python3 -B - "$y/census.json" <<'PY'
import json, struct, sys
sys.path.insert(0, "tools")
from byte_progress import load_registry
from elf_index import sections
data = open("artifacts/node/115/hl-node", "rb").read()
rd = [s for s in sections(data) if s["name"] == ".rela.dyn"][0]
got = dict()
for pos in range(rd["offset"], rd["offset"] + rd["size"], 24):
    o, inf, a = struct.unpack_from("<QQq", data, pos)
    got[o] = a
wins = load_registry(".")["windows"]
def label(va):
    for w in wins:
        if w.get("target") == "node115" and w["start"] <= va < w["end"]:
            return w["label"][:90]
    return "-"
for r in json.load(open(sys.argv[1]))["records"]:
    for b in r["bindings"]:
        d = b["destination"]
        fn = got.get(d, d)
        print(hex(r["start"]), b["offset"], b["symbol"][:60] or "(section-local)", hex(d), hex(fn), label(fn))
PY
echo "$ small-tier candidates rejected by the label gate (start, bytes, template symbol, relocation symbols)"
python3 -B - "$y/census.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
for r in d["rejected_small_unbound_candidates"]:
    print(hex(r["start"]), r["bytes"], r["source_symbol"][:80], r["relocation_symbols"])
PY
echo "$ python3 research/work-items/RE-009-i3910-storage-residual-fdes/residual.py --check"
python3 -B research/work-items/RE-009-i3910-storage-residual-fdes/residual.py --check
