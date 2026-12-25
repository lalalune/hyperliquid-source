#!/bin/bash
# Negative controls on disposable copies of this probe (run from anywhere; OUT must not exist):
#   is_none:    the three skip predicates replaced by Option::is_none
#   same-crate: Pc moved from types/ into src/lib.rs (no crate boundary)
# Each prints raw-equal bytes and non-relocation differences for both targets.
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "${1:-$root/work/abci-pc-stock-rmp-control}")
if [ -e "$out" ]; then echo "$out exists" >&2; exit 1; fi
mkdir -p "$out"
for name in is_none same-crate; do
    n=$out/$name/src-copy
    mkdir -p "$out/$name"
    cp -r "$p" "$n"
    rm -f "$n/result.json"
    sed -i "s#\.\./\.\./\.\./#$root/#g" "$n/Cargo.toml"
    sed -i "s#\.\./\.\./RE-002-i3929#$root/research/work-items/RE-002-i3929#" "$n/jem/Cargo.toml"
    python3 - "$n" "$name" <<"PY"
import sys
n, name = sys.argv[1], sys.argv[2]
t = open(n + "/types/src/lib.rs").read()
if name == "is_none":
    t2 = t.replace("skip_serializing_if = \"nz_none\"", "skip_serializing_if = \"Option::is_none\"")
    t2 = t2.replace("skip_serializing_if = \"none\"", "skip_serializing_if = \"Option::is_none\"")
    assert t2.count("Option::is_none\"") == 3
    open(n + "/types/src/lib.rs", "w").write(t2)
else:
    body = t.replace("use serde::Serialize;\n", "").replace("use std::num::NonZeroU64;\n", "")
    lib = open(n + "/src/lib.rs").read()
    assert lib.count("pub use pc_types::Pc;\n") == 1
    open(n + "/src/lib.rs", "w").write(lib.replace("pub use pc_types::Pc;\n", body))
PY
    RUSTFLAGS="-C save-temps" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$out/$name/u16 \
        cargo +1.95.0 build --release --offline --locked --manifest-path "$n/Cargo.toml" 2>&1 | grep Finished
    python3 - "$p" "$out/$name" "$name" <<"PY"
import runpy, sys
m = runpy.run_path(sys.argv[1] + "/check.py")
prefix = m["SYMBOL"] if sys.argv[3] == "is_none" else "_ZN7deps_pc1_"
found = {}
from pathlib import Path
for path in sorted((Path(sys.argv[2]) / "u16/release/deps").glob("pc-*.o")):
    for names, body, rels in m["OLD"]["helper"]["object_functions_xindex"](path.read_bytes()):
        for x in names:
            if x.startswith(prefix) and "Pc$GT$9serialize" in x:
                found.setdefault(len(body), (x, bytes(body), tuple(rels)))
for start, size in m["TARGETS"]:
    sym, body, rels = found[size]
    r = m["row"](start, size, body, rels, sym)
    print(sys.argv[3], hex(start), size, "raw_equal", r["raw_equal_bytes"],
          "non-relocation differences", len(r["non_relocation_difference_offsets"]))
PY
done
