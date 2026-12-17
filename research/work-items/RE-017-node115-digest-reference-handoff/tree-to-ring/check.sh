set -eu
p=$(dirname "$0")
rustc -V
cargo -V
python3 -V
readelf --version | head -1
python3 -B "$p/../verify.py"
python3 -B "$p/../packed-timer/verify.py"
python3 -B "$p/../calendar-shift/verify.py"
for task in replay-map-small-transition small-builder-root-origin small-builder-first-iterator small-builder-iterator small-map-builder-stop; do python3 -B "$p/../../RE-017-node115-$task/verify.py"; done
python3 -B "$p/verify.py"
cd src/node115-digest-reference-handoff
cargo test --offline --locked
cargo test --offline --locked --release
cargo clippy --offline --locked --all-targets -- -D warnings
