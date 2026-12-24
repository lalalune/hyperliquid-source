#!/usr/bin/env bash
# Run from root with a fresh directory under work/ and the new test directory.
set -eu
out=$1
tests=$2
base=979e2fa219541d989738686f494d3d5c00d0d557
mkdir -p "$out/src"
for dir in node115-event-context-id node115-vault-{address,create-context,identity-guards,redistribution,weight-update}; do
    ln -s "$PWD/src/$dir" "$out/src/$dir"
done
git archive "$base" src/vaults | tar -xf - -C "$out"
cp "$tests/ledger_cap_115.tsv" "$out/src/vaults/tests/"
# Keep identical ledger inputs and gate status checks. The baseline lacks the
# standalone cap API. Check for any unexpected existing diagnostic instead.
sed -e '/lifecycle::LeaderOverflow,/d' \
    -e '/^fn event_code/,/^}/d' \
    -e '/let mut trace = String::new();/,/trace.clear();/d' \
    -e 's/trace.push(event_code(event))/panic!("unexpected baseline event {event:?}")/' \
    -e '/assert_eq!(trace, fields\[9\]/d' \
    "$tests/ledger_cap_115.rs" > "$out/src/vaults/tests/ledger_cap_115.rs"
cargo test -q --locked --offline --manifest-path "$out/src/vaults/Cargo.toml" --target-dir "$out/target" --test ledger_cap_115
awk 'NR>1 && $10!="-" {missed++} END {print "baseline missing gate traces", missed, "of", NR-1}' "$tests/ledger_cap_115.tsv"
