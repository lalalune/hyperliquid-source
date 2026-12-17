set -euo pipefail
export RUSTUP_TOOLCHAIN=1.95.0
python3 -B "$(dirname "$0")/replay.py"
for profile in '' --release; do
    cargo test --locked --offline --manifest-path src/bridge/Cargo.toml $profile --test finished_flat -- --nocapture --test-threads=1 | sed 's/; finished in .*//'
done
echo "finished both profiles"
