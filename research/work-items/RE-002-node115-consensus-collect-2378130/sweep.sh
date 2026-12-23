#!/bin/bash
# Codegen-unit sweep: size of each Vec::from_iter instance per unit count, and whether the
# 235-byte from_iter body equals the census body (bodies.bin). Usage: sweep.sh OUT N...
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
known = set([blob])
sizes, same = [], 0
for o in sorted(build.glob(c.GROUP)):
    for names, body, rels in c.join.helper["object_functions_xindex"](o.read_bytes()):
        name = min(names)
        if "9from_iter17h" in name:
            sizes.append(len(body))
            same += bytes(body) in known
print("codegen-units", n, "from_iter sizes", sorted(sizes), "bodies equal to bodies.bin:", same)
PY
done
