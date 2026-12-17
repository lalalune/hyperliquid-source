#!/bin/sh
# RE-007-node115-hip3-oi-cap-pairs: static checks, then base / red / fixed
# Rust runs, then the packet's test on the current crate. Run from the
# repository root. Only independently built Rust runs.
#
# Repaired 2026-12-17: red and fixed copied integration.rs and schema.rs from
# the working tree, which no longer build on the base tree. They now apply the
# packet commit's own diff of those files to the base tree (the landed commit
# was rebased over other registry work, so its whole files do not build on the
# base either). base / red / fixed then reproduce validation.txt. The current
# run is new, and the script now exits 1 on an unexpected outcome.
set -eu
base=fdc5f7f63d9a9556c106652c6bf5a99eb8df04b8
packet_commit=48a8f7dddf86499d3fc654e5899d9e4daa64442b
packet=research/work-items/RE-007-node115-hip3-oi-cap-pairs
test=asset_to_oi_cap_is_an_array_of_uint_pairs
sha256sum artifacts/node/115/hl-node
python3 "$packet/verify.py" --target artifacts/node/115/hl-node
if python3 "$packet/verify.py" --target "$packet/replay.sh"; then
    echo 'digest control not detected'; exit 1
fi
mkdir -p work
tmp=$(mktemp -d work/oi-cap-pairs.XXXXXX)
mkdir "$tmp/base"
git archive "$base" src/dex-registry src/node115-date-time-display \
    src/node115-hip3-disabled-record src/node115-hip3-disabled-state-codec \
    | tar xf - -C "$tmp/base"
cp -r "$tmp/base" "$tmp/red"
git diff "$packet_commit^" "$packet_commit" -- src/dex-registry/tests/integration.rs \
    | (cd "$tmp/red" && patch -s -p1 --no-backup-if-mismatch)
cp -r "$tmp/red" "$tmp/fixed"
git diff "$packet_commit^" "$packet_commit" -- src/dex-registry/src/schema.rs \
    | (cd "$tmp/fixed" && patch -s -p1 --no-backup-if-mismatch)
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
echo "outcome:$outcome"
if [ "$outcome" != ' base:pass red:fail fixed:pass current:pass' ]; then
    echo 'unexpected outcome'; exit 1
fi
echo 'expected outcome: base passes, red fails, fixed and current pass'
