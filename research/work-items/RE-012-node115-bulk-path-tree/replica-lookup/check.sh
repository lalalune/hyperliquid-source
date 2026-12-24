set -euo pipefail
p=research/work-items/RE-012-node115-bulk-path-tree/replica-lookup
c=src/node115-bulk-path-tree
rustc -V
cargo -V
python3 -V
sha256sum "$c"/{Cargo.lock,src/lib.rs,tests/discovery.rs}
python3 -B "$p/replay.py"
python3 -B "$p/../verify.py" --target artifacts/node/115/hl-node
python3 -B research/work-items/RE-012-node115-startup-directory-admission/verify.py
for profile in dev release; do
    cargo test --offline --locked --manifest-path "$c/Cargo.toml" --profile "$profile" -- --test-threads=1 2>&1 | sed "s|$PWD/||g"
done
