//! Exercise the two complete wire schemas before using the projected vote.
use action_wire::user::{nested::global::GlobalVote, ContainerMode};
use exchange::set_bole::BoleVote;

pub fn project<'a>(vote: &GlobalVote<'a>) -> BoleVote<'a> {
    let change = BoleVote::from_global(vote).unwrap();
    for mode in [ContainerMode::Map, ContainerMode::Array] {
        let bytes = vote.encode(mode).unwrap();
        let parsed = GlobalVote::decode(&bytes).unwrap();
        assert_eq!(BoleVote::from_global(&parsed), Some(change));
        assert!(GlobalVote::decode(&bytes[..bytes.len() - 1]).is_none());
    }
    change
}
