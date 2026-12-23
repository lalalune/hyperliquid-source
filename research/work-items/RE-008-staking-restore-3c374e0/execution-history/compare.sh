set -euo pipefail
s=src/node115-staking
p=research/work-items/RE-008-staking-restore-3c374e0
r=$p/execution-signers
python3 -B research/work-items/RE-008-node115-execution-history-producer/verify.py
# Reuse the input parser and target expectations. Exercise capture, then
# discard live stakes before calling the history walker at three bounds.
sed '/^        assert_eq!(row.project/,$d' "$r/compare.rs" >work/compare_history.rs
cat >>work/compare_history.rs <<'RS'
        use node115_staking::snapshot::history::{HistoryRows, StakeHistory};
        let mut history = StakeHistory {
            rows: HistoryRows::Ring(Default::default()), anchor: 0
        };
        live.active_stakes = row.stake.active;
        history.capture_execution(5, row.stake.limit, &live, &row.members, 2);
        let omit = live.active_stakes.is_empty();
        live.active_stakes.clear();
        row.members.clear();
        let want = if omit { w += 1; vec![] } else { m += 1; vec![(5,expected)] };
        for bound in [None,Some(4)] {
            assert_eq!(history.execution_updates(bound,&state,&live),want,"case {i}");
        }
        assert!(history.execution_updates(Some(5),&state,&live).is_empty());
    }
    assert!(tokens.next().is_none());
    println!("332 captures, {w} empty sources omitted, {m} published, 996 scans matched");
}
RS
for mode in debug release; do
  flag=
  if [[ $mode == release ]]; then flag=--release; fi
  cargo build --offline --locked --manifest-path "$s/Cargo.toml" $flag
  rustc --edition 2024 work/compare_history.rs -L dependency="$s/target/$mode/deps" --extern node115_staking="$s/target/$mode/libnode115_staking.rlib" -o work/compare-history
  python3 "$r/input.py" | work/compare-history
done
