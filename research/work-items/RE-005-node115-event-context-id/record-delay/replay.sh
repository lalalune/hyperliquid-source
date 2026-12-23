set -eu
p=research/work-items/RE-005-node115-event-context-id
d=$p/record-delay
w=$1
rustc -V
sha256sum artifacts/node/115/hl-node "$p/record-utc/clock.lock"
bash "$d/build.sh" "$w"
sha256sum <"$w/clock.rs"
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$p/record-token-failure" python3 "$d/check.py" "$w/linked"
deps=$w/target/release/deps
rustc --edition 2021 -O -C overflow-checks=yes "$d/boundary.rs" -L dependency="$deps" --extern clock="$w/libclock.rlib" --extern chrono=$(echo "$deps"/libchrono-*.rlib) -o "$w/test-clock"
"$w/test-clock"
