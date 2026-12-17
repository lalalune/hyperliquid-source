set -euo pipefail
p=$(dirname "$0")
s=src/node115-owned-frame-send
args=(--manifest-path "$s/Cargo.toml" --offline --locked)
{
rustc +1.95.0 -Vv
sha256sum "$s"/{Cargo.lock,lib.rs,tests/cancel.rs}
cargo +1.95.0 test "${args[@]}"
cargo +1.95.0 test "${args[@]}" --release
cargo +1.95.0 clippy "${args[@]}" --all-targets -- -D warnings
for mode in '' --release; do
    cargo +1.95.0 test "${args[@]}" $mode --test cancel -- --nocapture --test-threads=1
done
} 2>&1 | sed "s|$PWD|<repo>|g;s/ *$//" >"$p/tests.log"
sed -i '$ { /^$/d; }' "$p/tests.log"
python3 -B "$p/check.py" >"$p/static.log"
