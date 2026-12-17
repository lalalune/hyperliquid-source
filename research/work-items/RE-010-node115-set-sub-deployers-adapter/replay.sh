#!/bin/sh
# RE-010-node115-set-sub-deployers-adapter: run the #115 adapter 0x29467e0 from its
# entry on raw 11 (setSubDeployers) in tools/x86_115.py, once with the dispatcher
# call at 0x294767d hooked (records.tsv, gate.tsv) and once with the dispatcher
# and its bodies run from their bytes (the 29 records of the action packet's
# oracle.tsv must come back unchanged). Then replay gate.tsv and records.tsv
# against registry::deploy_account_gate_allows and check that three wrong gates
# fail. Run from the repository root with the packet staged. Only the offline
# interpreter and independently built Rust run; the captured node never does.
set -eu
packet=research/work-items/RE-010-node115-set-sub-deployers-adapter
sha256sum artifacts/node/115/hl-node
python3 --version
python3 -c 'import capstone; print("capstone", capstone.__version__)'
python3 "$packet/verify.py" --target artifacts/node/115/hl-node
if python3 "$packet/verify.py" --target "$packet/replay.sh" > /dev/null 2>&1; then
    echo 'digest control not detected'; exit 1
fi
echo 'digest control: verify.py refuses another input'
mkdir -p work
tmp=$(mktemp -d work/set-sub-deployers-adapter.XXXXXX)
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
        --manifest-path "$tmp/src/dex-registry/Cargo.toml" --test deploy_account_gate_emulated \
        > "$tmp/gate.log" 2>&1 && grep -q '^test result: ok. 2 passed' "$tmp/gate.log"
}
status=0
if run; then
    echo 'deploy_account_gate_emulated (gate.tsv and records.tsv): 2 passed'
else
    grep -E '^(error|test result)|panicked|left|right' "$tmp/gate.log" | head -8
    echo 'deploy_account_gate_emulated: FAILED'; status=1
fi
registry="$tmp/src/dex-registry/src/registry.rs"
cp "$registry" "$tmp/registry.rs.orig"
mutate() {
    cp "$tmp/registry.rs.orig" "$registry"
    sed -i "$1" "$registry"
    if cmp -s "$registry" "$tmp/registry.rs.orig"; then
        echo "mutation $2: pattern not found"; status=1
    elif run; then
        echo "mutation $2: SURVIVES"; status=1
    else
        echo "mutation $2: fails: $(grep -m1 -A1 'panicked at' "$tmp/gate.log" | tail -1)"
    fi
}
mutate 's/byte < 3 || flag_7b9 != 0/byte < 2 || flag_7b9 != 0/' 'bound 3 -> 2'
mutate 's/4 => flag_7b8 != 0/4 => flag_7b9 != 0/' 'byte 4 reads +0x7b9'
mutate 's/byte < 3 || flag_7b9 != 0/byte < 3 || flag_7b8 != 0/' 'other bytes read +0x7b8'
cp "$tmp/registry.rs.orig" "$registry"
rm -rf "$tmp"
exit "$status"
