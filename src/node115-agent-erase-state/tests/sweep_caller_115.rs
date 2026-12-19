#![cfg(feature = "tracker")]
//! Node #115 agent-sweep caller slice `0x2be3e9c..0x2be4149` (inside `0x2bdf8f0`), executed on the
//! target bytes (research/work-items/RE-001-i3914-l1-shared-sweep-caller-exec) and replayed through
//! `advance_sweep` (hour gate and exchange +0x4230 counter) and `nonce::prune_nonces` (the nonce
//! floor the caller passes to `0x3be7fc0` in RDX).
use node115_agent_erase_state::{Moment, advance_sweep, nonce::prune_nonces};
use node115_daycount_date::node115_date_from_ce_days;
use node115_nonce_key_decode::{
    sequence::pending::{Words, main_map::read_agent_tracker},
    tuple::Record,
};
use std::num::NonZeroI32;

const VECTORS: &str = include_str!("sweep_caller_vectors.tsv");

fn moment(s: &str) -> Moment {
    let v: Vec<i64> = s.split('.').map(|x| x.parse().unwrap()).collect();
    Moment::new(v[0] as i32, v[1] as u32, v[2] as u32).expect("valid moment")
}

fn words(m: Moment, packed: i32) -> Words {
    let (day, second, nanos) = m.parts();
    assert_eq!(
        node115_date_from_ce_days(day) as i32,
        packed,
        "packed date of day {day}"
    );
    (NonZeroI32::new(packed).unwrap(), second, nanos)
}

/// Floor observed through the prune: values below it go, the floor itself stays.
fn pruned_floor_holds(now: Words, floor: u64) {
    let (mut t, _) = read_agent_tracker(b"[[],[],[]]", 0, 9, &mut vec![], |_, _, _| None).unwrap();
    let mut values = vec![floor, floor.saturating_add(1)];
    if floor > 0 {
        values.insert(0, floor - 1);
    }
    t.agents.linked.state.nonces.push(Record {
        key: [3; 20],
        values,
    });
    prune_nonces(&mut t, now);
    let rows = &t.agents.linked.state.nonces;
    assert_eq!(rows.len(), 1, "row kept for floor {floor}");
    let mut kept = vec![floor];
    if floor < u64::MAX {
        kept.push(floor + 1);
    }
    assert_eq!(rows[0].values, kept, "floor {floor}");
}

#[test]
fn caller_gate_counter_and_floor_match_115() {
    let (mut sweeps, mut skips) = (0, 0);
    for line in VECTORS.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 9, "row {line}");
        let id = f[0];
        let (prev, now) = (moment(f[1]), moment(f[2]));
        let (pp, np) = f[3].split_once('.').unwrap();
        let _ = words(prev, pp.parse().unwrap());
        let now_words = words(now, np.parse().unwrap());
        let mut counter: u64 = f[4].parse().unwrap();
        let got = advance_sweep(prev, now, &mut counter);
        assert_eq!(counter, f[7].parse::<u64>().unwrap(), "counter, case {id}");
        match f[5] {
            "skip" => {
                assert_eq!(got, None, "gate, case {id}");
                skips += 1;
            }
            "sweep" => {
                assert_eq!(
                    got,
                    Some(f[6].parse().unwrap()),
                    "passed counter, case {id}"
                );
                pruned_floor_holds(now_words, f[8].parse().unwrap());
                sweeps += 1;
            }
            other => panic!("branch {other}"),
        }
    }
    assert_eq!((sweeps, skips), (170, 354));
}
