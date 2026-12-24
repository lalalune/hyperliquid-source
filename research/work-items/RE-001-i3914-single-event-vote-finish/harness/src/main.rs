//! End of a single-event vote: node #115 0x5375fa0 and its copy 0x28abef0.
#![forbid(unsafe_code)]
mod claim;

use claim::*;
use std::hint::black_box;
use vote_tracker::*;

#[global_allocator]
static ALLOC: jem::Jem = jem::Jem;

fn voters(votes: &Votes, claim: &Claim) -> Option<Users> {
    votes.by_claim.get(claim).map(|v| v.users.keys().cloned().collect())
}

/// The voters are collected again and dropped in #115 too; any rule applied to them left no code.
#[inline(always)]
fn report(votes: Votes) {
    let Some(claim) = votes.agreed.as_ref().ok() else { return };
    let Some(_voted) = voters(&votes, claim) else { return };
}

#[inline(never)]
fn finish_event(tracker: &mut VoteTracker) -> Option<Users> {
    let event = Event;
    let votes = tracker.votes.remove(&event)?;
    let voted = if let Ok(claim) = &votes.agreed { voters(&votes, claim) } else { None };
    report(votes);
    voted
}

// Further users of the generic callees. They keep the callees out of line, as in the node, where they have
// other callers. They are a build device, not a claim about the node.
#[inline(never)]
fn has_claim(m: &L1Map<Claim, Voters>, k: &Claim) -> bool {
    m.get(k).is_some()
}
#[inline(never)]
fn claim_info(m: &L1Map<Claim, Voters>, k: &Claim) -> u64 {
    m.get(k).map_or(7, |v| v.info[0])
}
#[inline(never)]
fn all_users(m: &L1Map<Address, ()>) -> Users {
    m.keys().cloned().collect()
}
#[inline(never)]
fn drop_votes(v: Votes) {
    black_box(1);
    drop(v)
}
#[inline(never)]
fn drop_users(a: Users) {
    black_box(3);
    drop(a)
}

fn main() {
    let mut tracker = black_box(VoteTracker { head: [0; 3], votes: L1Map::new() });
    // Through a pointer: the node's callers are in another unit, so its arguments stay as written.
    let finish: fn(&mut VoteTracker) -> Option<Users> = black_box(finish_event);
    black_box(finish(&mut tracker));
    let claim = black_box(Claim { kind: Kind::K0, release: None, body: [0; 28] });
    let claims = black_box(L1Map::new());
    black_box((has_claim(&claims, &claim), claim_info(&claims, &claim)));
    black_box(all_users(&black_box(L1Map::new())));
    drop_users(black_box(Users::new()));
    drop_votes(black_box(Votes { agreed: Err(()), by_claim: L1Map::new() }));
    black_box(L1Map::Large::<Claim, Voters>(Default::default()));
}
