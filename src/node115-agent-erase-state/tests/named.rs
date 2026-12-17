#![cfg(feature = "tracker")]
use node115_agent_erase_state::{Allowance, Moment, apply_approval};
use node115_nonce_key_decode::sequence::pending::{
    main_agent::MainAgent, main_map::read_agent_tracker, removal_time,
};

#[test]
fn replacement_above_cap_locks_owner_after_deadline_validation() {
    let (mut state, _) =
        read_agent_tracker(b"[[],[],[]]", 0, 9, &mut Vec::new(), |_, _, _| None).unwrap();
    let now = Moment::new(719163, 17, 123000000).unwrap();
    let mut write = |key, name: &str, expiry: Option<&[u8]>, allowance| {
        let next = MainAgent {
            address: [key; 20],
            valid_until: expiry.map(|x| removal_time(x).unwrap()),
        };
        apply_approval(&mut state, [9; 20], Some(name.into()), next, now, allowance)
    };
    for key in 1..=4 {
        assert_eq!(
            write(key, &key.to_string(), None, Allowance::ChainMember),
            (418, None)
        );
    }
    assert_eq!(
        write(5, "5", None, Allowance::Volume(9_999_999)),
        (0x5a, Some(3))
    );
    assert_eq!(write(5, "1", None, Allowance::Volume(0)), (418, None));
    assert_eq!(
        write(
            0,
            "1",
            Some(b"1970-01-01T00:00:23.122999999"),
            Allowance::Volume(0)
        ),
        (0x58, None)
    );
    assert_eq!(
        write(
            0,
            "1",
            Some(b"1970-01-01T00:00:23.123"),
            Allowance::Volume(0)
        ),
        (0x173, None)
    );
    assert_eq!(state.agents.linked.agent_to_user.len(), 5);
    assert_eq!(state.user_to_extra_agents[0].1[0].agent.address, [5; 20]);
    assert_eq!(
        state.agents.linked.state.pending[0].1.first().unwrap().0,
        [1; 20]
    );
}
