#!/bin/sh
# RE-007-node115-main-oi-state-fields: static checks, base / red / fixed Rust
# runs, then a compile probe of the exchange tests' Main literals. Run from the
# repository root. Only independently built Rust runs.
#
# Repaired 2026-12-17: red, fixed and the literal probe read integration.rs,
# lib.rs, schema.rs and the exchange tests from the working tree, which no
# longer build on the base tree. red and fixed now apply the packet commit's
# own diff of those files to the base tree (the landed commit was rebased over
# other registry work, so its whole files do not build on the base either),
# and the probe side once named "current" now reads the packet commit and is
# named "packet". These runs reproduce validation.txt. Two runs are new: the
# packet's test on the current crate, and the current exchange literals
# against the current crate. The script now exits 1 on an unexpected outcome.
set -eu
base=7453b0b39b790a052f7769609325b919c98ba6fa
packet_commit=830f7c7aceef8021af6989ac0bb3ebf67d95be99
packet=research/work-items/RE-007-node115-main-oi-state-fields
test=main_oi_state_fields_match_node115_helpers
repo=$(pwd)
sha256sum artifacts/node/115/hl-node
python3 "$packet/verify.py" --target artifacts/node/115/hl-node
if python3 "$packet/verify.py" --target "$packet/replay.sh"; then
    echo 'digest control not detected'; exit 1
fi
# Shared roles (array header, key/end stages, uint writer, asset_to_oi_cap entry).
python3 research/work-items/RE-007-node115-hip3-oi-cap-pairs/verify.py \
    --target artifacts/node/115/hl-node | tail -2
mkdir -p work
tmp=$(mktemp -d work/main-oi-state.XXXXXX)
mkdir "$tmp/base"
git archive "$base" src/dex-registry src/node115-date-time-display \
    src/node115-hip3-disabled-record src/node115-hip3-disabled-state-codec \
    | tar xf - -C "$tmp/base"
cp -r "$tmp/base" "$tmp/red"
git diff "$packet_commit^" "$packet_commit" -- src/dex-registry/tests/integration.rs \
    | (cd "$tmp/red" && patch -s -p1 --no-backup-if-mismatch)
cp -r "$tmp/red" "$tmp/fixed"
git diff "$packet_commit^" "$packet_commit" -- src/dex-registry/src/lib.rs \
    src/dex-registry/src/schema.rs | (cd "$tmp/fixed" && patch -s -p1 --no-backup-if-mismatch)
export CARGO_TERM_COLOR=never CARGO_BUILD_JOBS=4 RUST_TEST_THREADS=1
cargo --version
outcome=
for dir in base red fixed; do
    echo "== $dir"
    if (cd "$tmp/$dir" && CARGO_TARGET_DIR=../target-$dir cargo test --offline \
            --locked -q --manifest-path src/dex-registry/Cargo.toml 2>&1); then
        echo "$dir: cargo test passed"; outcome="$outcome $dir:pass"
    else
        echo "$dir: cargo test FAILED"; outcome="$outcome $dir:fail"
    fi
done
echo "== current: $test on the working tree at $(git rev-parse --short HEAD)"
if CARGO_TARGET_DIR="$tmp/target-current" cargo test --offline --locked -q \
        --manifest-path src/dex-registry/Cargo.toml --test integration "$test" \
        > "$tmp/current.log" 2>&1 && grep -q '^test result: ok. 1 passed' "$tmp/current.log"; then
    grep '^test result' "$tmp/current.log"
    echo "current: $test passed"; outcome="$outcome current:pass"
else
    grep -E '^(error|test result)|panicked|left|right' "$tmp/current.log" | head -8
    echo "current: $test FAILED"; outcome="$outcome current:fail"
fi
# src/exchange needs crates missing from the offline registry, so its tests are
# not built here. Its six `DexMetadata::Main` literals are compiled instead:
# the packet's literals against the fixed types must build, the base ones must
# not, and the current literals must build against the current crate.
for side in packet base current; do
    probe="$tmp/probe-$side"
    crate=../fixed/src/dex-registry
    [ "$side" = current ] && crate="$repo/src/dex-registry"
    mkdir -p "$probe/src"
    printf '[package]\nname = "probe"\nversion = "0.0.0"\nedition = "2021"\n\n[dependencies]\ndex-registry = { path = "%s" }\n\n[workspace]\n' \
        "$crate" > "$probe/Cargo.toml"
    python3 - "$side" "$base" "$packet_commit" > "$probe/src/lib.rs" <<'EOF'
import re, subprocess, sys
side, base, packet = sys.argv[1:4]
rev = {'base': base, 'packet': packet}.get(side)
out = ['use dex_registry::schema::DexMetadata;', 'pub fn literals() -> Vec<DexMetadata> {', '    vec![']
n = 0
for name in ('integration', 'trading', 'funding', 'margin_acceptance', 'placement', 'stake_gate'):
    path = f'src/exchange/tests/{name}.rs'
    text = (open(path).read() if rev is None else
            subprocess.run(['git', 'show', f'{rev}:{path}'], capture_output=True, text=True, check=True).stdout)
    for m in re.finditer(r'DexMetadata::Main \{[^}]*\}', text):
        out.append('        ' + m.group(0) + ',')
        n += 1
print('\n'.join(out + ['    ]', '}']))
print(f'{side}: {n} Main literals from src/exchange/tests', file=sys.stderr)
EOF
    if (cd "$probe" && CARGO_TARGET_DIR=../target-probe cargo build --offline -q \
            > "../probe-$side.log" 2>&1); then
        echo "$side literals: build passed"; outcome="$outcome $side-literals:pass"
    else
        grep -E '^error' "$tmp/probe-$side.log" | sort | uniq -c
        echo "$side literals: build FAILED"; outcome="$outcome $side-literals:fail"
    fi
done
echo "outcome:$outcome"
expected=' base:pass red:fail fixed:pass current:pass packet-literals:pass base-literals:fail current-literals:pass'
if [ "$outcome" != "$expected" ]; then
    echo 'unexpected outcome'; exit 1
fi
echo 'expected outcome: base passes, red fails, fixed and current pass; packet and current literals build, base literals do not'
