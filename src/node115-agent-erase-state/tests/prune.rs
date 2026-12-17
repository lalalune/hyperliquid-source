#![cfg(feature = "tracker")]
use node115_agent_erase_state::nonce::{Counters, prune_nonces};
use node115_nonce_key_decode::{
    sequence::pending::{main_map::read_agent_tracker, removal_time},
    tuple::Record,
};

#[test]
fn rejected_row_disappears_and_floor_survives() {
    let (mut t, _) = read_agent_tracker(b"[[],[],[]]", 0, 9, &mut vec![], |_, _, _| None).unwrap();
    let now = removal_time(b"1970-01-03T0:0:0.001999999").unwrap();
    let mut c = Counters::default();
    assert!(
        c.admit(&mut t, [3; 20], [3; 20], 0, now, &[[1; 20]; 19])
            .is_err()
    );
    for (k, values) in [(2, vec![0, 1, 2]), (4, vec![0]), (1, vec![u64::MAX])] {
        t.agents.linked.state.nonces.push(Record {
            key: [k; 20],
            values,
        });
    }
    prune_nonces(&mut t, now);
    assert_eq!(
        t.agents.linked.state.nonces,
        vec![
            Record {
                key: [2; 20],
                values: vec![1, 2]
            },
            Record {
                key: [1; 20],
                values: vec![u64::MAX]
            }
        ]
    );
}
