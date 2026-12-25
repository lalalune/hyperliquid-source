//! RE-011 #3917. A new `Bridge2State` against the members that the reader `0x30f5f90` of node #115
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) puts when a state has none.
//!
//! The rows come from interpreting the reader and the writer in
//! `research/work-items/RE-011-i3917-bridge-absent-members/verify.py`.
use bridge::{Bridge2State, state_rmp::encode_bridge2_msgpack};
use global_constants::ChainName;

const ORACLE: &str = include_str!("../../../research/work-items/RE-011-i3917-bridge-absent-members/oracle.tsv");

fn row(name: &str) -> Vec<u8> {
    let cells = ORACLE.lines().map(|line| line.split('\t').collect::<Vec<_>>());
    let [row] = <[_; 1]>::try_from(cells.filter(|cells| cells[0] == name).collect::<Vec<_>>()).unwrap();
    assert_eq!(row[1], "accepted", "{name}");
    (0..row[2].len()).step_by(2).map(|i| u8::from_str_radix(&row[2][i..i + 2], 16).unwrap()).collect()
}

#[test]
fn new_state_has_the_values_of_absent_members() {
    let mut state = Bridge2State::new(ChainName::Mainnet, [0; 20]);
    assert_eq!([&[0xcb][..], &state.dvpd.to_be_bytes()].concat(), row("dvpd"));
    // Members that a file must have. The oracle's file has these.
    (state.eth_id_to_deposit_votes.member_fraction, state.eth_id_to_deposit_votes.hsc_i) = (1.0, 0.25);
    state.tracker_names = ["D", "S", "V", "K", "F"].map(Into::into);
    assert_eq!(encode_bridge2_msgpack(&state, true).unwrap(), row("all six"));
}
