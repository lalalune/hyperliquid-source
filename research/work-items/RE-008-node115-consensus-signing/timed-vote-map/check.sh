#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C CARGO_TARGET_DIR="$PWD/work/pr11149"
node=artifacts/node/115/hl-node
crate=src/node115-consensus
testfile=$crate/tests/timed_vote_map.rs
mkdir -p "$CARGO_TARGET_DIR"
echo 'RE-008 #3926/#3928 node #115 timed vote map'
uname -sm
rustc -V
cargo -V
objdump --version | sed -n '1p'
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $node" | sha256sum -c -
sha256sum "$node" "$crate/Cargo.lock" "$testfile"

# Decode from the unwind start, then retain selected instruction VAs.
show() {
    local end
    end=$(awk -v start="0x$1" '$1 == start {print $2}' work/index/node-115-fde.tsv)
    test -n "$end"
    echo "0x$1..$end"
    objdump -dw -Mintel --start-address="0x$1" --stop-address="$end" "$node" |
        grep -E "^[[:space:]]*($2):" | sed 's/ <.*//'
}
show 5960010 '5960255|5960265'
show 59615d0 '5961630|5961662|5961667|5961680|59616a1|59616e1|59616e5'
show 4dbf950 '4dbf97e|4dbf98a|4dbf98e|4dbf992|4dbf9b8|4dbf9bd|4dbf9c7|4dbfa30|4dbfa36'
show 5b2e330 '5b2e3(50|58|5d|61|66|6e|72|76|7b|82|92|b7|be|c7|ce|d6|dd|e5|ec|fb)|5b2e4(07|11|1a|22|26|2a|2d|2f)|5b2e5aa'
show 5967060 '5967225|5967232'
show 5967290 '5967445|5967452'
show 4de66a0 '4de66(a4|a6|a9|ab|b2)'
show 4de6670 '4de66(74|76|79|7b|82)'
show 51ffde0 '51ffdf7|51ffe0[049c]|51ffff7|51ffffb|52000(11|25|29|2c|37|4b|4f|65|8f)'
show 58221e0 '58221fd|5822200|582220d'
show 59681d0 '5968(1f2|210|22e|24c|26a|284|29e|2b8|2dd)'
show 5822910 '58229(15|1c|2f|3a|41|57|70|7e|82|cf|e8)'
show 5200810 '5200827|520083[47c]|5200a2e|5200a59'
show 5822b90 '5822b(91|98|a7|aa|b6|cc|cf|d3|d5|d9)'
show 58223a0 '58223(a0|a4|a8|aa|ae|c5)'

run_cargo() {
    local warnings=work/pr11149-cargo.err
    cargo "$@" --offline --locked --quiet --manifest-path "$crate/Cargo.toml" 2>"$warnings" ||
        { cat "$warnings" >&2; return 1; }
    sed -n '/^warning:/p' "$warnings" | sort | uniq -c
}
rustfmt --edition 2024 --check "$testfile"
echo 'debug'
run_cargo test --test timed_vote_map
echo 'release'
run_cargo test --release --test timed_vote_map

# Replace the signed round with the selected QC round only in a temporary adapter.
run_cargo build --lib
sed 's/value: s.high_qc_round,/value: tc.high_qc_round,/' "$testfile" >work/pr11149_mutant.rs
lib=$CARGO_TARGET_DIR/debug
rustc --edition=2024 --test work/pr11149_mutant.rs -L dependency="$lib/deps" \
    --extern node115_consensus="$lib/libnode115_consensus.rlib" -o work/pr11149_mutant
echo 'negative control, expected rejection at offset 7557'
if work/pr11149_mutant >work/pr11149-negative.log 2>&1; then
    echo 'mutant unexpectedly passed' >&2
    exit 1
fi
cat work/pr11149-negative.log
grep -q 'duplicate=true, offset=7557' work/pr11149-negative.log
echo 'PASS: same-size round substitution rejected'
