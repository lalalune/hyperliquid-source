#![cfg(feature = "tracker")]
use node115_agent_erase_state::{Moment, erase_decoded};
use node115_nonce_key_decode::sequence::pending::{main_map::read_agent_tracker, removal_time};

#[test]
fn repeated_erase_keeps_expiry_and_creates_only_the_touched_maps() {
    let owner = "00".repeat(20);
    let addr = "fe".repeat(20);
    let input =
        format!(r#"[[],[["{owner}",[["",null,"{addr}"],["","1-1-2T0:0:0","{owner}"]]]],[]]"#);
    let (mut state, n) =
        read_agent_tracker(input.as_bytes(), 0, 8, &mut Vec::new(), |_, _, _| None).unwrap();
    assert_eq!(n, input.len());
    let now = Moment::new(1, 86399, 1_000_000_000).unwrap();
    assert_eq!(erase_decoded(&mut state, [1; 20], "", now), 0x5c);
    assert_eq!(state.user_to_extra_agents[1], ([1; 20], vec![]));
    assert!(state.agents.linked.state.pending.is_empty());
    let expiry = removal_time(b"1-1-2T0:0:0").unwrap();
    for address in [[0xfe; 20], [0; 20]] {
        assert_eq!(erase_decoded(&mut state, [0; 20], "", now), 0x1a2);
        let pending = &state.agents.linked.state.pending;
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0], ([0; 20], [(address, (expiry.0, 5, 0))].into()));
        if address == [0xfe; 20] {
            assert_eq!(
                state.user_to_extra_agents[0].1[0].agent.valid_until,
                Some(expiry)
            );
        }
    }
    assert_eq!(erase_decoded(&mut state, [0; 20], "", now), 0x5c);
    assert!(state.user_to_extra_agents[0].1.is_empty());
    assert_eq!(state.agents.linked.state.pending[0].1.len(), 1);
}
