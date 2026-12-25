#!/usr/bin/env bash
set -euo pipefail
packet=research/work-items/RE-008-node115-i3926-a
mkdir -p work
tmp=$(mktemp -d work/i3926-a.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/src"
d=$tmp/src/node115-consensus
cp -R src/node115-consensus "$d"
ln -s "$PWD/research" "$tmp/research"
for dep in "$PWD"/src/node115-*; do
    if [[ "$(basename "$dep")" != node115-consensus ]]; then
        ln -s "$dep" "$tmp/src/"
    fi
done
patch --batch --fuzz=0 -d "$d" -p1 < "$packet/secondary.patch"
python3 -B "$packet/oracle.py" "$d/tests" > "$tmp/observed.log"
diff -u "$packet/observed.log" "$tmp/observed.log"
export CARGO_TARGET_DIR="$PWD/$tmp/target"
test_consensus() {
    cargo +1.95.0 test -j2 --locked --offline --quiet --manifest-path "$d/Cargo.toml" --test multistep_trace "$@"
}
test_consensus
cargo +1.95.0 test -j2 --locked --offline --quiet --manifest-path "$d/Cargo.toml" --test register_batches --test size_stats --lib
# Omit the secondary branch as on base, then freeze its membership decision.
for mode in absent frozen; do
    cp "$d/src/voting/add_tx.rs" "$tmp/saved"
    if [[ $mode == absent ]]; then
        sed -i 's/|| (self.secondary_broadcasters.contains(\&meta.broadcaster)/|| (false/' "$d/src/voting/add_tx.rs"
        expected=J05
    else
        sed -i 's/|| (self.secondary_broadcasters.contains(\&meta.broadcaster)/|| (true/' "$d/src/voting/add_tx.rs"
        expected=J07
    fi
    if test_consensus multistep_traces_match_node115 > "$tmp/$mode" 2>&1; then exit 1; fi
    grep -A2 -F "$expected" "$tmp/$mode"
    cp "$tmp/saved" "$d/src/voting/add_tx.rs"
done
