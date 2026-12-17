set -euo pipefail
r=$(dirname "$0")
a=$(dirname "$r")
d=$a/../RE-017-node115-digest-reference-handoff
v=src/node115-digest-vote-admission
rustc -V
cargo -V
python3 -V
readelf --version | head -1
sha256sum artifacts/node/115/hl-node "$v"/{Cargo.toml,Cargo.lock,tracker.rs,tests/producer.rs}
cargo test --offline --locked --manifest-path "$v/Cargo.toml" --test producer
rustfmt --edition 2024 --check "$v/tracker.rs" "$v/tests/producer.rs"
bash "$a/recheck-rows/check.sh"
python3 -B "$d/recheck-replay/verify.py"
python3 -B "$d/selection-once/verify.py"
