set -euo pipefail
d=$(dirname "$0")
p=$(dirname "$d")
r=src/node115-fee-trial
mkdir -p work
w=$(mktemp -d work/packed-writes.XXXXXXXX)
rustc -V; cargo -V; python3 -V
sha256sum artifacts/node/115/hl-node "$r/lib.rs" "$r/tests/packed.rs"
python3 "$p/verify.py" | cmp - "$p/verification.json"
python3 "$p/discount-lanes/static.py" | cmp - "$p/discount-lanes/static.log"
python3 "$d/stores.py" | cmp - "$d/static.log"
for mode in '' --release; do
    echo "cargo test${mode:+ $mode}"
    cargo test --offline --locked --manifest-path "$r/Cargo.toml" $mode --tests -- --nocapture --test-threads=1 >"$w/out" 2>&1
    grep -E 'masks |test result:' "$w/out" | sed 's/; finished in .*//'
done
mkdir -p "$w/trial/tests" "$w/node115-daycount-date"
cp "$r/tests/packed.rs" "$w/trial/tests/"
cp "$r"/Cargo.* "$w/trial/"
cp -r src/node115-daycount-date/{src,Cargo.toml} "$w/node115-daycount-date/"
while IFS='|' read -r name old new; do
    python3 - "$r/lib.rs" "$w/trial/lib.rs" "$old" "$new" <<'PY'
from pathlib import Path
import sys
src, dest, old, new = sys.argv[1:]
s = Path(src).read_text()
if s.count(old) != 1:
    raise ValueError(old)
Path(dest).write_text(s.replace(old, new))
PY
    if cargo test --offline --locked --manifest-path "$w/trial/Cargo.toml" --release --test packed >"$w/out" 2>&1; then
        echo "survived $name"
        exit 1
    fi
    grep -q 'packed_benefit_and_record_order ... FAILED' "$w/out"
    echo "rejected $name"
    grep -A2 'assertion .* failed' "$w/out"
done <<'CASES'
swap-pairs|minimum(original[i], adjusted[i])|minimum(original[i ^ 2], adjusted[i ^ 2])
quiet-payload|minimum(original[i], adjusted[i])|minimum(if original[i].is_nan() { f64::from_bits(original[i].to_bits() ^ (1u64 << 51)) } else { original[i] }, adjusted[i])
lost-high-mask|benefits.into_iter().fold|benefits.into_iter().take(2).fold
skip-child|affiliates.iter().chain|affiliates.iter().take(0).chain
CASES
