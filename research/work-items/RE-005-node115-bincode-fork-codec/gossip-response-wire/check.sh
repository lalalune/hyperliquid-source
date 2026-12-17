set -euo pipefail
dir=$(dirname "$0")
s=src/bincode-fork
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp "$dir/compare.sh" "$tmp"
sed 's/with_limit_bytes(limit),/with_limit_bytes(limit - 1),/' "$dir/compare.rs" >"$tmp/compare.rs"
if bash "$tmp/compare.sh" >"$tmp/control" 2>&1; then exit 1; fi
grep -A2 'assertion .* failed' "$tmp/control"
for profile in debug release; do
  echo "$profile"
  cargo test --quiet --offline --locked --manifest-path "$s/Cargo.toml" --profile "${profile/debug/dev}" |grep 'test result:'
done
bash "$dir/compare.sh"
