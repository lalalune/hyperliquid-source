#![cfg(feature = "tracker")]
use node115_agent_erase_state::{Moment, consume_pending, sweep_agents};
use node115_nonce_key_decode::{
    sequence::pending::{
        main_agent::{ExtraAgent, MainAgent},
        main_map::read_agent_tracker,
        removal_time,
    },
    tuple::Record,
};

#[test]
fn expired_and_absent_owners_are_released_after_grace() {
    let (mut t, _) = read_agent_tracker(b"[[],[],[]]", 0, 9, &mut vec![], |_, _, _| None).unwrap();
    let now = Moment::new(719163, 86397, 5).unwrap();
    let at = removal_time(b"1970-01-01T23:59:57.000000005").unwrap();
    let earlier = removal_time(b"1970-01-01T23:59:57.000000004").unwrap();
    let due = removal_time(b"1970-01-02T0:0:3.000000005").unwrap();
    let clock = removal_time(b"1970-01-03T0:0:0.001").unwrap();
    let primary = |k, valid_until| MainAgent {
        address: [k; 20],
        valid_until,
    };
    t.agents.user_to_main_agent =
        vec![([9; 20], primary(5, None)), ([8; 20], primary(1, Some(at)))];
    t.user_to_extra_agents.push((
        [8; 20],
        vec![ExtraAgent {
            name: "x".into(),
            agent: primary(2, Some(earlier)),
        }],
    ));
    let l = &mut t.agents.linked;
    l.agent_to_user = vec![
        ([5; 20], [9; 20]),
        ([2; 20], [8; 20]),
        ([1; 20], [8; 20]),
        ([3; 20], [8; 20]),
    ];
    l.state.pending.push(([8; 20], [([3; 20], due)].into()));
    l.state.nonces.push(Record {
        key: [2; 20],
        values: vec![0, 1],
    });
    sweep_agents(&mut t, &[[8; 20]].into(), now, clock);
    assert_eq!(
        t.agents.user_to_main_agent,
        vec![([8; 20], primary(1, Some(at)))]
    );
    assert!(t.user_to_extra_agents.is_empty());
    let l = &t.agents.linked;
    assert_eq!(l.agent_to_user.len(), 4);
    assert_eq!(l.state.nonces[0].values, [1]);
    assert_eq!(
        l.state.pending,
        vec![
            ([8; 20], [([2; 20], due), ([3; 20], due)].into()),
            ([9; 20], [([5; 20], due)].into())
        ]
    );
    consume_pending(&mut t, now.after_six_seconds(), &Default::default());
    assert_eq!(t.agents.linked.agent_to_user, vec![([1; 20], [8; 20])]);
    assert!(t.agents.linked.state.nonces.is_empty());
}

#[test]
fn delayed_hours_select_the_old_counter_once() {
    use node115_agent_erase_state::advance_sweep;
    let at = |day, sec, ns| Moment::new(719_163 + day, sec, ns).unwrap();
    let mut counter = 39;
    let midnight = at(1, 0, 0);
    let edge = at(1, 10, 0);
    for (a, b) in [
        (at(-1, 7200, 0), at(0, 0, 0)),
        (at(0, 0, 0), at(0, 10, 0)),
        (at(0, 86399, 1_999_999_999), midnight),
        (midnight, at(1, 9, 999_999_999)),
        (edge, at(2, 10, 0)),
    ] {
        assert_eq!(advance_sweep(a, b, &mut counter), None);
        assert_eq!(counter, 39);
    }
    assert_eq!(advance_sweep(midnight, edge, &mut counter), Some(39));
    assert_eq!(counter, 0);
    assert_eq!(advance_sweep(edge, at(3, 7210, 0), &mut counter), Some(0));
    assert_eq!(counter, 1);
    counter = u64::MAX;
    assert_eq!(advance_sweep(edge, midnight, &mut counter), Some(u64::MAX));
    assert_eq!(counter, 15);
}
