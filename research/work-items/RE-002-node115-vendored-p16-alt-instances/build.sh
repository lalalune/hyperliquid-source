set -eu
target=$(realpath -m "$1")
cd "$(dirname "$0")/harness"
cargo +1.95.0 rustc -p alt_trading_json_decode_bin --release --features second --offline --locked --target-dir "$target" -- -Csave-temps
