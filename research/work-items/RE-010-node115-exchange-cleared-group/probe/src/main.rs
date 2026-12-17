//! RE-010 probe for #115 0x2420c90: one vote against a group with cleared words.
#![forbid(unsafe_code)]
use std::hint::black_box;
use support::{Group, CHAIN_THREE, OTHER_CHAINS};

/// Stand-in for the 240-byte action, dropped at 0x24385a0. That drop can
/// unwind: the target's exception table covers its cleanup call. The real
/// type is an enum. Its unused tag values put it first in `Ballot`.
pub struct Action(Tag, [u64; 29]);

#[derive(PartialEq)]
#[repr(u64)]
pub enum Tag {
    First,
    Second,
}

impl Drop for Action {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(*black_box(&self.0) != Tag::Second);
    }
}

/// Read by 0x28b02b0 as a tag and 32 bytes, then a tag and 20 bytes.
pub struct Voter {
    pub validator: Option<[u8; 32]>,
    pub address: Option<[u8; 20]>,
}

/// The state at exchange +0x3d40.
pub struct Votes(pub [u64; 9]);
/// Target of the reference at +0xf0. Its type is not recovered.
pub struct Context(pub [u64; 9]);
pub struct Selected(pub [u64; 30]);

/// The caller fills this 312-byte record at 0x2bf036d..0x2bf03cb.
pub struct Ballot<'a> {
    pub action: Action,
    pub context: &'a Context,
    pub votes: &'a mut Votes,
    pub voter: Voter,
}

/// Opaque stand-in for 0x2699750.
#[inline(never)]
fn vote(votes: &mut Votes, action: Action, voter: &Voter, context: &Context, group: &Group) -> Selected {
    let (votes, ..) = black_box((votes, &action, voter, context, group));
    assert!(votes.0[0] != 1);
    black_box(Selected([0; 30]))
}

fn submit(action: Action, votes: &mut Votes, voter: &Voter, context: &Context, group: &Group) -> Selected {
    vote(votes, action, voter, context, group)
}

#[inline(never)]
pub fn vote_cleared(chain: u8, ballot: Ballot) -> Selected {
    let members = if chain == 3 {
        CHAIN_THREE.members.clone()
    } else {
        OTHER_CHAINS.members.clone()
    };
    submit(
        ballot.action,
        ballot.votes,
        &ballot.voter,
        ballot.context,
        &Group { members, threshold: 0, other: 0 },
    )
}

/// The other call of 0x2699750, at 0x2bf0323, borrows the group unchanged.
#[inline(never)]
pub fn vote_listed(ballot: Ballot, group: &Group) -> Selected {
    vote(ballot.votes, ballot.action, &ballot.voter, ballot.context, group)
}

fn main() {
    black_box(vote_cleared as fn(u8, Ballot) -> Selected);
    black_box(vote_listed as fn(Ballot, &Group) -> Selected);
}
