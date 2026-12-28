#!/usr/bin/env bash
# RE-010 #3914. From the repository root, with an empty scratch directory.
set -euo pipefail
d=$(realpath "${1:?scratch directory}")
packet=$(dirname "$0")
mkdir -p "$d"
cp -r "$packet/harness" "$d/rmp"
cp -r "$packet/../RE-008-node115-p02-nonce-set-provider/harness" "$d/unit2"
cp "$d/rmp/src/main.rs" "$d/unit2/src/main.rs"
cp -r "$packet/../RE-010-node115-action-logic-byte-matches/jem_serde" "$d/json"
cp -r "$d/json" "$d/depth"
sed -i 's/serde_json = "=1.0.154"/serde_json = { version = "=1.0.154", features = ["unbounded_depth","raw_value"] }/' "$d/depth/Cargo.toml"

for tag in rmp unit2 json depth; do
    args=()
    case "$tag" in
        unit2) args=(--config profile.release.package.nonces_bin.codegen-units=2)
               file=nonces/src/lib.rs ;;
        rmp)   file=nonces/src/lib.rs ;;
        *)     file=src/main.rs ;;
    esac
    # Supply the observed path, line and column to rustc as build inputs.
    python3 - "$d/$tag/$file" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
s = p.read_text().replace('        assert!(nonces.', '            assert!(nonces.')
line, = (i for i, text in enumerate(s.splitlines()) if 'nonce invariant' in text)
p.write_text('\n'*(140-line)+s)
PY
    export RUSTFLAGS="-Clinker=$PWD/research/work-items/RE-001-node115-five-record-names/keep.sh --cap-lints allow --remap-path-prefix=$HOME=~ --remap-path-prefix=$file=l1/src/nonce_set.rs"
    export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$d/$tag-target KEEP=$d/$tag.objects
    mkdir "$KEEP"
    cargo +1.95.0 --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' \
        "${args[@]}" build --release --manifest-path "$d/$tag/Cargo.toml" \
        --target x86_64-unknown-linux-gnu --locked --offline -j3
done
python3 -B "$packet/providers.py" "$d"
