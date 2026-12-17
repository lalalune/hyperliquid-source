#!/bin/sh
# RE-007-node115-oi-state-emulation: re-derive oracle.tsv by running the #115
# writers in tools/x86_115.py, then base / red / fixed Rust runs and the
# src/exchange tests. Run from the repository root. Only the offline
# interpreter and independently built Rust run; the captured node never does.
set -eu
base=3f48b10a5548356ef9f898c3870d5bc848f4de5e
packet=research/work-items/RE-007-node115-oi-state-emulation
sha256sum artifacts/node/115/hl-node
python3 --version
python3 "$packet/verify.py" --target artifacts/node/115/hl-node
if python3 "$packet/verify.py" --target "$packet/replay.sh" > /dev/null 2>&1; then
    echo 'digest control not detected'; exit 1
fi
echo 'digest control: verify.py refuses another input'
mkdir -p work
tmp=$(mktemp -d work/oi-state-emulation.XXXXXX)
mkdir "$tmp/base"
git archive "$base" src/dex-registry src/node115-date-time-display \
    src/node115-hip3-disabled-record src/node115-hip3-disabled-state-codec \
    | tar xf - -C "$tmp/base"
mkdir -p "$tmp/base/$packet"
cp "$packet/oracle.tsv" "$tmp/base/$packet/"
cp -r "$tmp/base" "$tmp/red"
cp src/dex-registry/tests/oi_state_emulated.rs "$tmp/red/src/dex-registry/tests/"
# landed: the base encoders against the primitive and Main vectors only (the
# Hip3 test needs 64-bit keys, which the base BTreeMap<u32, u64> cannot hold).
cp -r "$tmp/base" "$tmp/landed"
python3 - src/dex-registry/tests/oi_state_emulated.rs \
    > "$tmp/landed/src/dex-registry/tests/oi_state_emulated.rs" <<'PY'
import sys
text = open(sys.argv[1]).read()
text = text[:text.index('fn schema(')]
for old, new in (('use std::collections::{BTreeMap, BTreeSet};', 'use std::collections::BTreeSet;'),
                 ('{DexMetadata, Hip3Schema, RecentOiBucketGuard, WireMode}',
                  '{DexMetadata, RecentOiBucketGuard, WireMode}'),
                 ('use dex_registry::sub_deployers::SubDeployers;\n', '')):
    assert old in text
    text = text.replace(old, new)
print(text, end='')
PY
cp -r "$tmp/red" "$tmp/fixed"
cp src/dex-registry/src/schema.rs "$tmp/fixed/src/dex-registry/src/"
cp src/dex-registry/tests/integration.rs "$tmp/fixed/src/dex-registry/tests/"
export CARGO_TERM_COLOR=never CARGO_BUILD_JOBS=4 RUST_TEST_THREADS=1
cargo --version
for dir in base landed red fixed; do
    echo "== $dir"
    if (cd "$tmp/$dir" && CARGO_TARGET_DIR=../target-$dir cargo test --offline \
            --locked -q --manifest-path src/dex-registry/Cargo.toml > ../$dir.log 2>&1); then
        grep -E '^test result' "$tmp/$dir.log"
        echo "$dir: cargo test passed"
    else
        grep -E '^(error|test result)|expected `|found `' "$tmp/$dir.log" | head -8
        echo "$dir: cargo test FAILED"
    fi
done
echo '== src/exchange (current tree, widened key)'
if cargo test --offline --locked -q --manifest-path src/exchange/Cargo.toml > "$tmp/exchange.log" 2>&1; then
    awk '/^test result/ {p += $4; f += $6} END {print "exchange: " p " passed, " f " failed"}' "$tmp/exchange.log"
else
    grep -E '^(error|test result)|FAILED|panicked' "$tmp/exchange.log" | head -8
    echo 'exchange: cargo test FAILED'
fi
