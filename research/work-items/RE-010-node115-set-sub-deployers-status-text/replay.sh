#!/bin/sh
# RE-010-node115-set-sub-deployers-status-text: re-derive messages.tsv by running
# the #115 deploy dispatcher on raw 11 and then the message wrapper 0x25f77a0 and
# the drop 0x2df6730 on its error, as the exchange consumer 0x2c70fe0 does, in
# tools/x86_115.py; replay the texts against SetSubDeployersActionError::message
# and check that a wrong 0x158 text fails. Run from the repository root with the
# packet staged. Only the offline interpreter and independently built Rust run;
# the captured node never does.
set -eu
packet=research/work-items/RE-010-node115-set-sub-deployers-status-text
sha256sum artifacts/node/115/hl-node
python3 --version
python3 "$packet/verify.py" --target artifacts/node/115/hl-node
if python3 "$packet/verify.py" --target "$packet/replay.sh" > /dev/null 2>&1; then
    echo 'digest control not detected'; exit 1
fi
echo 'digest control: verify.py refuses another input'
mkdir -p work
tmp=$(mktemp -d work/set-sub-deployers-status-text.XXXXXX)
# The tests' include_str! paths name every oracle file the suite reads.
oracles=$(grep -ho '"\.\./\.\./\.\./research/work-items/[^"]*"' src/dex-registry/tests/*.rs \
    | sed 's|^"\.\./\.\./\.\./||; s|"$||' | sort -u)
# shellcheck disable=SC2086
git ls-files -z src/dex-registry src/node115-date-time-display \
    src/node115-hip3-disabled-record src/node115-hip3-disabled-state-codec $oracles \
    | xargs -0 tar cf - | tar xf - -C "$tmp"
export CARGO_TERM_COLOR=never CARGO_BUILD_JOBS=4 RUST_TEST_THREADS=1
cargo --version
run() {
    CARGO_TARGET_DIR="$tmp/target" cargo test --offline --locked -q \
        --manifest-path "$tmp/src/dex-registry/Cargo.toml" --test set_sub_deployers_action_emulated \
        > "$tmp/action.log" 2>&1 && grep -q '^test result: ok. 1 passed' "$tmp/action.log"
}
status=0
if run; then
    echo 'set_sub_deployers_action_emulated (oracle.tsv and messages.tsv): 1 passed'
else
    grep -E '^(error|test result)|panicked|left|right' "$tmp/action.log" | head -8
    echo 'set_sub_deployers_action_emulated: FAILED'; status=1
fi
registry="$tmp/src/dex-registry/src/registry.rs"
cp "$registry" "$tmp/registry.rs.orig"
sed -i 's/"Invalid input length"/"Invalid input"/' "$registry"
if cmp -s "$registry" "$tmp/registry.rs.orig"; then
    echo 'mutation: 0x158 text not found'; status=1
elif run; then
    echo 'mutation: 0x158 text "Invalid input" SURVIVES'; status=1
else
    echo "mutation: 0x158 text \"Invalid input\" fails: $(grep -m1 -A1 'panicked at' "$tmp/action.log" | tail -1)"
fi
cp "$tmp/registry.rs.orig" "$registry"
rm -rf "$tmp"
exit "$status"
