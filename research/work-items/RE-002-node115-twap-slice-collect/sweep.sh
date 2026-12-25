#!/bin/bash
# Codegen-unit sweep: size of each Vec::from_iter / FilterMap::next instance per unit count, and whether the
# 1077-byte bodies equal the census bodies (bodies.bin). Usage: sweep.sh OUT N...
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "$1"); shift
for n in "$@"; do
    RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$n \
        CARGO_TARGET_DIR=$out/s$n cargo +1.95.0 build --release --locked --manifest-path "$p/Cargo.toml" >/dev/null 2>&1
    python3 - "$p" "$out/s$n" "$n" <<"PY"
import importlib.util, sys
from pathlib import Path
p, build, n = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
spec = importlib.util.spec_from_file_location("census", p / "census.py")
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
blob = (p / "bodies.bin").read_bytes()
known = set(blob[i:i + 1077] for i in range(0, len(blob), 1077))
sizes, same = [], 0
for o in sorted(build.glob(c.GROUP)):
    for names, body, rels in c.join.helper["object_functions_xindex"](o.read_bytes()):
        name = min(names)
        if "9from_iter17h" in name or "4next17h" in name and "filter_map" in name:
            sizes.append(len(body))
            same += bytes(body) in known
print("codegen-units", n, "from_iter/next sizes", sorted(sizes), "bodies equal to bodies.bin:", same)
PY
done
