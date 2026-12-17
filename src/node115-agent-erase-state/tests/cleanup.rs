#![cfg(feature = "tracker")]
use node115_agent_erase_state::{Moment, consume_pending, write_primary};
use node115_nonce_key_decode::{
    sequence::pending::{main_agent::MainAgent, main_map::read_agent_tracker},
    tuple::Record,
};

#[test]
fn midnight_replacement_then_reuse() {
    let (mut t, _) =
        read_agent_tracker(b"[[],[],[]]", 0, 9, &mut Vec::new(), |_, _, _| None).unwrap();
    let now = Moment::new(719163, 86397, 17).unwrap();
    let agent = |k| MainAgent {
        address: [k; 20],
        valid_until: None,
    };
    for k in [1, 2] {
        assert_eq!(write_primary(&mut t, [9; 20], agent(k), now), 418);
    }
    t.agents.linked.state.nonces.push(Record {
        key: [1; 20],
        values: vec![88],
    });
    consume_pending(
        &mut t,
        Moment::new(719164, 3, 16).unwrap(),
        &Default::default(),
    );
    assert_eq!(
        write_primary(&mut t, [9; 20], agent(1), now.after_six_seconds()),
        0x173
    );
    consume_pending(&mut t, now.after_six_seconds(), &Default::default());
    assert!(t.agents.linked.state.nonces.is_empty());
    assert_eq!(t.agents.linked.agent_to_user, vec![([2; 20], [9; 20])]);
    assert_eq!(
        write_primary(&mut t, [9; 20], agent(1), now.after_six_seconds()),
        418
    );
    assert_eq!(
        t.agents.linked.state.pending[0].1.first().unwrap().0,
        [2; 20]
    );
}
