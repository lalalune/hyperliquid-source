#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-007-node115-i3920-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
export CARGO_TARGET_DIR="$PWD/work/i3920-a"
mkdir -p "$CARGO_TARGET_DIR"
tmp=$(mktemp -d work/i3920-a/replay.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
python3 "$p/static.py" > "$tmp/static.log"
diff -u "$p/static.log" "$tmp/static.log"
echo '2a22bd9e22a6bcf3770f413626e587b5326bcd610d8954fe481783b2fdda7915  research/work-items/RE-010-node115-gossip-priority-handler/cases.tsv' | sha256sum -c -
run_tests() {
 cargo +1.95.0 test --offline --locked -j2 --manifest-path "$1/Cargo.toml" --lib -- --test-threads=1 --nocapture
}
run_tests "$p" > "$tmp/tests.log"
grep -E '^(test tests::|tag=|test result:)' "$tmp/tests.log" | sed -E 's/ *finished in [0-9.]+s$//' > "$tmp/results"
diff -u "$p/results.log" "$tmp/results"
cat "$tmp/results"
cp "$p"/Cargo.{toml,lock} "$tmp/"
sed 's|../RE-010-node115|../../../research/work-items/RE-010-node115|' "$p/tests.rs" > "$tmp/tests.rs"
for edit in 's/price > limit/price >= limit/' 's/!reserve \&\& //' 's/round()/trunc()/' 's/registration.caller/registration.deployer/'; do
 sed "$edit" "$p/lib.rs" > "$tmp/lib.rs"
 if run_tests "$tmp" > "$tmp/control" 2>&1; then exit 1; fi
 grep -q 'test result: FAILED' "$tmp/control" || { tail "$tmp/control"; exit 1; }
 echo "$edit $(grep "test result: FAILED" "$tmp/control" | cut -d";" -f1-2)" >> "$tmp/rejected"
done
cat "$tmp/rejected"
diff -u "$p/controls.log" "$tmp/rejected"
