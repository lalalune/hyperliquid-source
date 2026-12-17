#![cfg(feature = "tracker")]
use node115_agent_erase_state::{Moment, clear_named, write_primary};
use node115_nonce_key_decode::sequence::pending::{
    main_agent::MainAgent, main_map::read_agent_tracker,
};

#[test]
fn clearing_swaps_in_last_primary_and_blocks_both_writers() {
    let rows = (1..=3)
        .map(|i| {
            format!(
                r#"["{}",[null,"{}"]]"#,
                format!("{i:02}").repeat(20),
                "ab".repeat(20)
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let wire = format!("[[{rows}],[],[]]");
    let (mut state, _) =
        read_agent_tracker(wire.as_bytes(), 0, 9, &mut Vec::new(), |_, _, _| None).unwrap();
    let now = Moment::new(1, 0, 0).unwrap();
    let clear = || MainAgent {
        address: [0; 20],
        valid_until: None,
    };
    assert_eq!(write_primary(&mut state, [1; 20], clear(), now), 0x1a2);
    assert_eq!(state.agents.user_to_main_agent[0].0, [3; 20]);
    assert_eq!(write_primary(&mut state, [1; 20], clear(), now), 0x173);
    state.agents.linked.state.pending[0].1.clear();
    assert_eq!(clear_named(&mut state, [1; 20], "x", now), 0x173);
    assert!(state.user_to_extra_agents.is_empty());
    assert_eq!(clear_named(&mut state, [2; 20], "x", now), 0x5c);
}
