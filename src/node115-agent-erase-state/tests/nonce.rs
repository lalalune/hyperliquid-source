#![cfg(feature = "tracker")]
use node115_agent_erase_state::{
    Moment, consume_pending,
    nonce::{Counters, Rejection},
};
use node115_nonce_key_decode::sequence::pending::{main_map::read_agent_tracker, removal_time};

#[test]
fn failed_first_attempt_retains_empty_row_and_cleanup_allows_reuse() {
    let (mut t, _) = read_agent_tracker(b"[[],[],[]]", 0, 9, &mut vec![], |_, _, _| None).unwrap();
    let key = [8; 20];
    let now = removal_time(b"1970-01-01T0:0:0.000999999").unwrap();
    let mut c = Counters {
        attempts: u64::MAX - 1,
        accepted: u64::MAX - 1,
    };
    let table = [[1; 20]; 19];
    assert_eq!(
        c.admit(&mut t, key, key, 86_400_001, now, &table),
        Err(Rejection {
            tag: 0xcc,
            nonce: 86_400_001,
            bound: Some(86_400_000)
        })
    );
    assert!(t.agents.linked.state.nonces[0].values.is_empty());
    assert_eq!(c.accepted, u64::MAX - 1);
    c.admit(&mut t, key, key, 86_400_000, now, &table).unwrap();
    assert_eq!(
        c.admit(&mut t, key, key, 86_400_000, now, &table)
            .unwrap_err()
            .tag,
        0xcd
    );
    t.agents.linked.state.pending.push((
        [3; 20],
        [(key, removal_time(b"1970-01-01T0:0:0").unwrap())].into(),
    ));
    consume_pending(
        &mut t,
        Moment::new(719163, 0, 999999).unwrap(),
        &Default::default(),
    );
    c.admit(&mut t, key, key, 86_400_000, now, &table).unwrap();
    assert_eq!(
        c,
        Counters {
            attempts: u64::MAX,
            accepted: u64::MAX
        }
    );
}
