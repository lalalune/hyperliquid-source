#!/usr/bin/env bash
set -euo pipefail
out=$1
bash research/work-items/RE-005-compact-operation-50c5a90/build.sh "$out"
rel="$out/x86_64-unknown-linux-gnu/release"
save_objects() {
    local tag
    tag=$(find "$rel/deps" -samefile "$rel/indented" -printf '%f')
    mkdir "$out/$1"
    cp "$rel/deps/$tag".*.rcgu.o "$out/$1/"
}
save_objects control
# Restore vendored struct and variant dispatch, keeping the output trait bound.
python3 - "$out/json/src/ser.rs" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
s = path.read_text()
source = Path('src/node-runtime/vendor/serde_json-1.0.154/src/ser.rs').read_text()
first = "impl<'a, W, F> ser::SerializeStruct for"
last = 'struct MapKeySerializer'
dispatch = source[source.index(first):source.index(last)].replace('W: io::Write', 'W: ProbeOutput')
path.write_text(s[:s.index(first)] + dispatch + s[s.index(last):])
PY
export CARGO_TARGET_DIR="$PWD/$out" RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=13 CARGO_BUILD_JOBS=4
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$out/harness/Cargo.toml" --bin indented -- -Ccodegen-units=4
save_objects variant
