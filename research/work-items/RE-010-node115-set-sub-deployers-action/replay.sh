#!/bin/sh
# RE-010-node115-set-sub-deployers-action: re-derive oracle.tsv by running the
# #115 deploy dispatcher 0x2c47660 on raw 11 (setSubDeployers) from its entry to
# its return in tools/x86_115.py, replay it against DexRegistry::set_sub_deployers,
# run the Rust mutation controls and then the whole dex-registry suite. Run from
# the repository root with the packet staged. Only the offline interpreter and
# independently built Rust run; the captured node never does.
set -eu
packet=research/work-items/RE-010-node115-set-sub-deployers-action
sha256sum artifacts/node/115/hl-node
python3 --version
python3 "$packet/verify.py" --target artifacts/node/115/hl-node
if python3 "$packet/verify.py" --target "$packet/replay.sh" > /dev/null 2>&1; then
    echo 'digest control not detected'; exit 1
fi
echo 'digest control: verify.py refuses another input'
mkdir -p work
tmp=$(mktemp -d work/set-sub-deployers-action.XXXXXX)
# The tests' include_str! paths name every oracle file the suite reads.
oracles=$(grep -ho '"\.\./\.\./\.\./research/work-items/[^"]*"' src/dex-registry/tests/*.rs \
    | sed 's|^"\.\./\.\./\.\./||; s|"$||' | sort -u)
# shellcheck disable=SC2086
git ls-files -z src/dex-registry src/node115-date-time-display \
    src/node115-hip3-disabled-record src/node115-hip3-disabled-state-codec $oracles \
    | xargs -0 tar cf - | tar xf - -C "$tmp"
export CARGO_TERM_COLOR=never CARGO_BUILD_JOBS=4 RUST_TEST_THREADS=1
cargo --version
status=0
if CARGO_TARGET_DIR="$tmp/target" cargo test --offline --locked -q \
        --manifest-path "$tmp/src/dex-registry/Cargo.toml" --test set_sub_deployers_action_emulated \
        > "$tmp/action.log" 2>&1 && grep -q '^test result: ok. 1 passed' "$tmp/action.log"; then
    echo 'set_sub_deployers_action_emulated: 1 passed'
else
    grep -E '^(error|test result)|panicked|left|right' "$tmp/action.log" | head -8
    echo 'set_sub_deployers_action_emulated: FAILED'; status=1
fi
python3 "$packet/mutate.py" "$tmp" || status=1
if CARGO_TARGET_DIR="$tmp/target" cargo test --offline --locked -q \
        --manifest-path "$tmp/src/dex-registry/Cargo.toml" > "$tmp/suite.log" 2>&1; then
    awk '/^test result/ {p += $4; f += $6} END {print "dex-registry: " p " passed, " f " failed"}' "$tmp/suite.log"
else
    grep -E '^(error|test result)|FAILED|panicked|left|right' "$tmp/suite.log" | head -8
    echo 'dex-registry: cargo test FAILED'; status=1
fi
rm -rf "$tmp"
exit "$status"
