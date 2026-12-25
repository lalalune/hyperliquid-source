set -euo pipefail
d=$(dirname "$0")
p=$(dirname "$d")
r=src/node115-fee-trial
mkdir -p work
w=$(mktemp -d work/trial-lanes.XXXXXXXX)
rustc -V; cargo -V; gcc -dumpfullversion; python3 -V
sha256sum artifacts/node/115/hl-node "$r"/tests/discount.{rs,tsv}
sha256sum -c "$p/MANIFEST.sha256" >/dev/null
python3 "$p/verify.py" | cmp - "$p/verification.json"
python3 "$d/static.py" | cmp - "$d/static.log"
gcc -std=c11 -O2 -msse2 -fno-fast-math -Wall -Wextra -Werror "$d/lanes.c" -o "$w/lanes"
"$w/lanes" | cmp - "$r/tests/discount.tsv"
echo 'verified parent, static paths and all 22 SSE2 vectors'
for mode in '' --release; do
    (cd "$r" && cargo test --offline --locked $mode --tests -- --test-threads=1) 2>&1 |
        grep -E '^test (result|discount_benefit)'
done
mkdir "$w/trial" "$w/node115-daycount-date"
cp -r "$r"/{Cargo.toml,Cargo.lock,tests} "$w/trial/"
cp -r src/node115-daycount-date/{Cargo.toml,src} "$w/node115-daycount-date/"
while IFS='|' read -r name old new; do
    python3 - "$r/lib.rs" "$w/trial/lib.rs" "$old" "$new" <<'PY'
from pathlib import Path
import sys
source, dest, old, new = sys.argv[1:]
s = Path(source).read_text()
if s.count(old) != 1:
    raise ValueError(old)
Path(dest).write_text(s.replace(old, new))
PY
    if (cd "$w/trial" && cargo test --locked --offline --release --test discount) >"$w/output" 2>&1; then
        echo "survived $name"
        exit 1
    fi
    grep -q 'discount_benefit_and_active_bits ... FAILED' "$w/output"
    echo "rejected $name"
    grep -A2 'assertion .* failed' "$w/output"
done <<'CASES'
stop-equal|row[0] > volume|row[0] >= volume
stop-unordered|row[0] > volume|!(row[0] <= volume)
minimum-tie|base < adjusted|base <= adjusted
unordered-adjustment|adjusted.is_nan()|false
positive-only|v > 0.0|v >= 0.0
inclusive-benefit|(original[i] - adjusted[i]).max(0.0) != 0.0|original[i] - adjusted[i] >= 0.0
CASES
