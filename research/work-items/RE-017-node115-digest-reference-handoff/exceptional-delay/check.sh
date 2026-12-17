set -eu
p=$(dirname "$0")
rustc -V
cargo -V
python3 -V
readelf --version | head -1
python3 -B "$p/../verify.py"
python3 -B "$p/../packed-timer/verify.py"
python3 -B "$p/../calendar-shift/verify.py"
python3 -B "$p/verify.py"
cd src/node115-digest-reference-handoff
cargo test --offline --locked
cargo test --offline --locked --release
cargo clippy --offline --locked --all-targets -- -D warnings
