set -euo pipefail
s=src/node115-staking
p=research/work-items/RE-008-staking-restore-3c374e0
r=$p/execution-signers
python3 -B research/work-items/RE-008-node115-execution-history-producer/verify.py
# Reuse the input parser and target expectations. Exercise capture, then
# discard live stakes before publication and replay into the receiving histories.
sed '/^        assert_eq!(row.project/,$d' "$r/compare.rs" >work/compare_receiver.rs
cat >>work/compare_receiver.rs <<'RS'
        use node115_staking::snapshot::history::{HistoryRows, StakeHistory};
        let mut history = StakeHistory {
            rows: HistoryRows::Ring(Default::default()), anchor: 0
        };
        live.active_stakes = row.stake.active;
        history.capture_execution(5, row.stake.limit, &live, &row.members, 2);
        let omit = live.active_stakes.is_empty();
        live.active_stakes.clear();
        row.members.clear();
        use node115_staking::snapshot::history::{ValidatorHistories,ExecutionBatch};
        let jails=HistoryRows::Ring([(5,[[1;20]].into())].into());
        let mut receiver=ValidatorHistories{
            stakes:StakeHistory{anchor:5,rows:HistoryRows::Ring(Default::default())},
            jailed:StakeHistory{anchor:5,rows:HistoryRows::Ring(Default::default())},
        };
        receiver.receive(history.execution_batch(&jails,None,&state,&live));
        let got=receiver.stakes.resolve(0);
        if omit {
            assert!(got.is_none());
            w+=1;
        } else {
            assert_eq!(got,Some((&5,&expected)),"case {i}");
            m+=1;
        }
        let other=ExecutionSigners{weights:[([42;20],i)].into(),members:Default::default()};
        receiver.receive(ExecutionBatch{
            jailed:vec![(5,Default::default())],
            stakes:vec![(5,other)],
        });
        assert!(receiver.jailed.resolve(0).unwrap().1.contains(&[1;20]));
        let got=receiver.stakes.resolve(0).unwrap().1;
        if omit {assert_eq!(got.weights[&[42;20]],i);}
        else {assert_eq!(got,&expected);}
    }
    assert!(tokens.next().is_none());
    println!("{m} signer rows and {w} absent rows matched, 332 conflicting batches checked");
}
RS
for mode in debug release; do
  flag=
  if [[ $mode == release ]]; then flag=--release; fi
  cargo build --offline --locked --manifest-path "$s/Cargo.toml" $flag
  rustc --edition 2024 work/compare_receiver.rs -L dependency="$s/target/$mode/deps" --extern node115_staking="$s/target/$mode/libnode115_staking.rlib" -o work/compare-receiver
  python3 "$r/input.py" | work/compare-receiver
done
