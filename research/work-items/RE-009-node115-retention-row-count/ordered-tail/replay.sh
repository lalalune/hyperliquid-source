#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
mkdir -p work
w=$(mktemp -d work/tail.XXXXXXXX)
rustc +1.95.0 -Vv
python3 -B "$q/../verify.py"
for build in a b; do
    cargo +1.95.0 rustc --quiet --offline --locked --release --manifest-path src/node115-db/Cargo.toml --lib --target-dir "$w/$build" -- -C link-dead-code -C codegen-units=1 --emit=obj
done
python3 -B "$q/check.py" "$w"/{a,b}/release/deps/node115_db-*.o
cargo +1.95.0 test --offline --locked --quiet --release --manifest-path src/node115-db/Cargo.toml --target-dir "$w/a" --test checkpoint_tail -- --test-threads=1 | sed -E 's/finished in [0-9.]+s/finished/' | sed '${/^$/d;}'
