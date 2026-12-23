#!/usr/bin/env bash
# Re-apply each reverted or adjacent behaviour to net-utils and require tests/rate_charge_115.rs to fail.
set -u
cd "$(git rev-parse --show-toplevel)"
R=src/net-utils/src/rate_limiter.rs T=src/net-utils/src/tcp.rs
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$PWD/work/target}
keep=$(mktemp -d)
cp "$R" "$keep/r"; cp "$T" "$keep/t"
restore() { cp "$keep/r" "$R"; cp "$keep/t" "$T"; }
trap restore EXIT
run() { (cd src/net-utils && cargo test --offline --all-features --test rate_charge_115 2>&1); }
mutate() { # name file old new
  python3 - "$2" "$3" "$4" <<'P' || exit 2
import pathlib, sys
path, old, new = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
text = path.read_text()
assert text.count(old) == 1, (old, text.count(old))
path.write_text(text.replace(old, new))
P
  out=$(run); code=$?
  restore
  if grep -q "error\(\[E\|: could not compile\)" <<<"$out"; then echo "$1: DOES NOT COMPILE"; bad=1
  elif [ $code -ne 0 ]; then echo "$1: killed by $(sed -n 's/^test \(.*\) \.\.\. FAILED/\1/p' <<<"$out" | paste -sd,)"
  else echo "$1: SURVIVED"; bad=1; fi
}
bad=0
out=$(run) || { echo "baseline fails"; tail -20 <<<"$out"; exit 1; }
echo "baseline: $(grep '^test result' <<<"$out")"
mutate "facade folds mapped IPv4 (234b723118)" "$R" "        self.maybe_reset(now);
" "        self.maybe_reset(now);
        let ip = ip.to_canonical();
"
mutate "recorder folds mapped IPv4 (11e2491f9a)" "$T" "        let n = bytes as u64;
        match dir" "        let peer = peer.to_canonical();
        let n = bytes as u64;
        match dir"
mutate "invalid alert threshold replaced by 2.0 (b1a48f74fe)" "$R" "        // The constructor caps the interval before" "        let alert = alert.map(|mut c| {
            if !c.bucket_limit_mult_threshold.is_finite() || c.bucket_limit_mult_threshold <= 0.0 {
                c.bucket_limit_mult_threshold = 2.0;
            }
            c
        });
        // The constructor caps the interval before"
mutate "limit test is inclusive" "$R" "if row.amount <= limit {" "if row.amount < limit {"
mutate "total wraps" "$R" "row.amount.saturating_add(amount)" "row.amount.wrapping_add(amount)"
mutate "multiplier product wraps" "$R" "limit.saturating_mul(source.multiplier())" "limit.wrapping_mul(source.multiplier())"
mutate "first alert limit is kept" "$R" "self.alerts.insert(*key, limit).is_none()" "{ let new = !self.alerts.contains_key(key); self.alerts.entry(*key).or_insert(limit); new }"
exit $bad
