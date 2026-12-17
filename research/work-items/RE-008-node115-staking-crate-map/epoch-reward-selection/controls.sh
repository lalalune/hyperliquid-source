set -eu
d=$(mktemp -d work/epoch-reward.XXXXXXXX)
s=src/node115-staking
m=$d/control/node115-staking
mkdir -p "$m"
for dep in $(grep -o '\.\./node115-[a-z-]*"' "$s/Cargo.toml" | tr -d '"'); do
  ln -s "$PWD/$s/$dep" "$d/control/${dep##*/}"
done
cp -R "$s"/{Cargo.toml,Cargo.lock,src,tests} "$m/"
export CARGO_TARGET_DIR=$PWD/$d/control-target
for change in lag activation total minimum live; do
 cp "$s"/src/snapshot/{history,membership}.rs "$m/src/snapshot/"
 case $change in
 lag) sed -i 's/clock - 200/clock - 201/' "$m/src/snapshot/history.rs";;
 activation) sed -i 's/clock < self.anchor/clock <= self.anchor/' "$m/src/snapshot/history.rs";;
 total) sed -i 's/stake.current_stake/stake.epoch_min_stake/' "$m/src/snapshot/membership.rs";;
 minimum) sed -i 's/stake.epoch_min_stake/stake.current_stake/' "$m/src/snapshot/membership.rs";;
 live) sed -i 's/active_signers: self.weights(state, Some(row))/active_signers: self.weights(state, None)/' "$m/src/snapshot/membership.rs";;
 esac
 echo "$change"
 status=0
 cargo +stable test --locked --offline --manifest-path "$m/Cargo.toml" --test history_membership reward_snapshot > "$d/$change.log" 2>&1 || status=$?
 grep -E 'FAILED|panicked|left:|right:|test result:' "$d/$change.log"
 test "$status" = 101
 grep -q "^test result: FAILED" "$d/$change.log"
done
