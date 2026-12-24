//! Bridge vote tracker, end of one event: node #115 0x53758a0.
use hl_bridge_votes::*;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn voters(votes: &Votes, claim: &Claim) -> Option<Users> {
    votes.by_claim.get(claim).map(|v| v.users.keys().cloned().collect())
}

/// Validators that did not vote, once the share that did has reached the threshold.
fn missing(tracker: &VoteTracker, voted: &Users, validators: &&Users) -> Option<Vec<Address>> {
    if tracker.threshold == 0.0 {
        return None;
    }
    let n = validators.len();
    if n == 0 {
        return None;
    }
    let missing: Vec<Address> = validators.iter().cloned().filter(|u| !voted.contains(u)).collect();
    (tracker.threshold >= 1.0 - missing.len() as f64 / n as f64).then_some(missing)
}

/// The result is dropped in #115 too.
#[inline(always)]
fn report(tracker: &VoteTracker, votes: Votes, validators: &&Users) {
    let Some(claim) = votes.agreed.as_ref().ok() else { return };
    let Some(voted) = voters(&votes, claim) else { return };
    missing(tracker, &voted, validators);
}

#[inline(never)]
fn finish_event(tracker: &mut VoteTracker, event: &EventId, validators: &&Users) -> Option<Users> {
    let votes = tracker.votes.remove(event)?;
    let voted = votes.agreed.as_ref().ok().and_then(|claim| voters(&votes, claim));
    report(tracker, votes, validators);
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
fn remove_event(t: &mut VoteTracker, k: &EventId) -> bool {
    t.votes.remove(k).is_some()
}
#[inline(never)]
fn drop_votes(v: Votes) {
    black_box(1);
    drop(v)
}
#[inline(never)]
fn drop_claims(v: L1Map<Claim, Voters>) {
    black_box(2);
    drop(v)
}
#[inline(never)]
fn not_in(a: &Users, b: &Users) -> Vec<Address> {
    a.iter().cloned().filter(|u| !b.contains(u)).collect()
}
#[inline(never)]
fn to_vec(a: Users) -> Vec<Address> {
    a.into_iter().collect()
}
#[inline(never)]
fn push_nonzero(a: Users, out: &mut Vec<Address>) {
    for u in a {
        if u[0] != 0 {
            out.push(u)
        }
    }
}
#[inline(never)]
fn drop_users(a: Users) {
    black_box(3);
    drop(a)
}

fn main() {
    let mut list = to_vec(black_box(Users::new()));
    push_nonzero(black_box(Users::new()), &mut list);
    drop_users(black_box(Users::new()));
    black_box(list);
    let mut tracker = black_box(VoteTracker { head: [0; 3], votes: L1Map::new(), tail: 0, threshold: 0.5 });
    let event = black_box(EventId { a: 0, hash: [0; 32], b: 0, c: 0, d: 0 });
    let users = black_box(Users::new());
    // Through a pointer: the node's callers are in another unit, so its arguments stay as written.
    let finish: fn(&mut VoteTracker, &EventId, &&Users) -> Option<Users> = black_box(finish_event);
    black_box(finish(&mut tracker, &event, &&users));
    black_box(remove_event(&mut tracker, &event));
    let claim = black_box(Claim { user: [0; 20], amount: 1 });
    let claims = black_box(L1Map::new());
    black_box((has_claim(&claims, &claim), claim_info(&claims, &claim)));
    black_box((all_users(&black_box(L1Map::new())), not_in(&users, &users)));
    drop_votes(black_box(Votes { agreed: Err(()), by_claim: L1Map::new() }));
    drop_claims(black_box(L1Map::new()));
    black_box(L1Map::Large::<Claim, Voters>(Default::default()));
}
