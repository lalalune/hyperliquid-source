#!/bin/bash
set -euo pipefail
d=$(dirname "$0")
s=src/node115-event-context-id
export CARGO_TARGET_DIR=work/i3914/context
rustc -Vv
cargo -V
python3 -V
python3 -c 'import elftools;print("pyelftools",elftools.__version__)'
sha256sum "$d/../verify.py" "$s"/{lib.rs,paired.rs,Cargo.lock,tests/behavior_emulation_115.rs} research/work-items/RE-010-node115-l1-shared-behavior-emulation/vectors.tsv
python3 "$d/trace.py"
rustfmt --edition 2021 --check "$s/paired.rs" "$s/tests/behavior_emulation_115.rs"
for profile in dev release; do
    cargo test --locked --offline --profile "$profile" --manifest-path "$s/Cargo.toml" --quiet -- --test-threads=1
done
