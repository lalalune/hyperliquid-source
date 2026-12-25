#!/usr/bin/env bash
# One clean build and source-only extraction. Never run either ELF.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(realpath -m "${1:?output directory required}")
mkdir -p "$out"
cd "$here/harness"
export CARGO_TARGET_DIR="$out" CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_STRIP=none CFLAGS=-g0
cargo +1.95.0 metadata --offline --locked --format-version 1 --filter-platform x86_64-unknown-linux-gnu >"$out/metadata.json"
RUSTFLAGS=$(python3 - "$out/metadata.json" <<'PY'
import json
from pathlib import Path
import sys
pkgs = json.loads(Path(sys.argv[1]).read_text())["packages"]
for name in ("jsonrpsee-core", "jsonrpsee-types"):
    src, = [Path(p["manifest_path"]).parent for p in pkgs if p["name"] == name and p["version"] == "0.26.1"]
    print(f"--remap-path-prefix={src}=/home/ubuntu/hl/code_Mainnet/z_vendor/{name}", end=" ")
PY
)
export RUSTFLAGS="${RUSTFLAGS% }"
cargo +1.95.0 rustc --release --offline --locked --bin rpc_parse -- \
    -Ccodegen-units=16 -Csave-temps -Clink-arg=-Wl,--emit-relocs
python3 -B "$here/objects.py" "$out" "$out/objects.json"
sha256sum "$out/objects.json"
