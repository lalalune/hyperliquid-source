# Run at the repository root. Mutate temporary copies only.
set -euo pipefail
mkdir -p work
tmp=$(mktemp -d work/epoch-rate-input.XXXXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
s=src/node115-staking
crate=$tmp/node115-staking
mkdir -p "$crate/tests"
cp -R "$s"/{Cargo.toml,Cargo.lock,src} "$crate/"
cp "$s/tests/epoch_rate_input.rs" "$crate/tests/"
for dep in $(grep -o '^node115-[a-z-]* ' "$s/Cargo.toml"); do
    ln -s "$PWD/src/$dep" "$tmp/$dep"
done
export CARGO_TARGET_DIR="$PWD/$tmp/target" CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0
f=src/snapshot/membership.rs
for case_name in tag ring tree payload stake clock absent; do
    cp "$s/$f" "$crate/$f"
    case $case_name in
        tag) sed -i 's/tag != 1/tag \& 1 == 0/' "$crate/$f";;
        ring) sed -i 's/\.ok()/\.or_else(|i| i.checked_sub(1).ok_or(i)).ok()/' "$crate/$f";;
        tree) sed -i 's/rows.get(\&key).copied()/rows.range(..=key).next_back().map(|(_, v)| *v)/' "$crate/$f";;
        payload) sed -i 's/rows\[index\]\.1/rows[index].0/' "$crate/$f";;
        stake) sed -i 's/stake.current_stake/stake.epoch_min_stake/' "$crate/$f";;
        clock) sed -i '/let (_, row) = self.history/s/resolve(self.clock)/resolve(self.clock.saturating_sub(1))/' "$crate/$f";;
        absent) sed -i 's/return Some(0.0);/return None;/' "$crate/$f";;
    esac
    echo "$case_name"
    status=0
    cargo +1.95.0 test --locked --offline --manifest-path "$crate/Cargo.toml" \
        --test epoch_rate_input -- --test-threads=1 > "$tmp/log" 2>&1 || status=$?
    if [ "$status" != 101 ] || ! grep -q '^test result: FAILED' "$tmp/log"; then
        cat "$tmp/log"
        exit 1
    fi
    grep -E 'FAILED|panicked|left:|right:' "$tmp/log"
done
