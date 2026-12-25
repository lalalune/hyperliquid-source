use super::*;
trait Reached<S> { fn reached(&self, rule: &Share, set: &BTreeSet<S>) -> bool; }
impl Reached<Hash> for ValidatorSet {
    fn reached(&self, _: &Share, set: &BTreeSet<Hash>) -> bool { stake::has_quorum(self, self.quorum, set) }
}
impl Reached<Address> for &Users {
    fn reached(&self, rule: &Share, set: &Users) -> bool { share_quorum(rule, self, set) }
}
fn keys<K: Ord + Clone, V>(m: &L1Map<K, V>) -> BTreeSet<K> { m.keys().cloned().collect() }

#[inline(never)]
pub fn quorums(tracker: &mut VoteTracker, set: &ValidatorSet, validators: &&Users) -> Vec<Row> {
    let mut out = Vec::new();
    let mut it = Open(tracker.votes.iter_mut(), |votes: &Votes| if let Ok(_) = votes.agreed { false } else { true }); loop { let x = it.next(); if x.is_none() { break; } let (&height, votes) = x.unwrap();
        for (claim, Voters { signers, users }) in votes.by_claim.iter() {
            if decide(signers, users, set, &tracker.share, validators) {
                votes.agreed = Ok(copy(claim));
                let q = Quorum { claim: copy(claim), signers: signers.clone(), users: users.clone() }; out.push((height, q));
                break;
            }
        }
    }
    out
}
#[inline]
fn copy(claim: &Hash) -> Hash { let mut out = [0; 32]; out.copy_from_slice(claim); out }

fn share_quorum(rule: &Share, all: &&Users, set: &Users) -> bool {
    rule.0 == 0.0 || set.iter().cloned().filter(|u| all.contains(u)).count() as f64 > all.len() as f64 * rule.0
}

#[inline]
fn decide<A: Reached<Hash>, B: Reached<Address>>(signers: &L1Map<Hash, Signature>, users: &L1Map<Address, Signature>, a: &A, rule: &Share, b: &B) -> bool { a.reached(rule, &keys(signers)) && b.reached(rule, &keys(users)) }

#[inline(never)]
pub fn discard(q: Quorum) { black_box(1); drop(q) }


fn voters(votes: &Votes, claim: &Hash) -> Option<Users> {
    votes.by_claim.get(claim).map(|v| v.users.keys().cloned().collect())
}

fn missing(tracker: &VoteTracker2, voted: &Users, validators: &&Users) -> Option<Vec<Address>> {
    if tracker.second_fraction == 0.0 {
        return None;
    }
    let n = validators.len();
    if n == 0 {
        return None;
    }
    let missing: Vec<Address> = validators.iter().cloned().filter(|u| !voted.contains(u)).collect();
    (tracker.second_fraction >= 1.0 - missing.len() as f64 / n as f64).then_some(missing)
}

#[inline(always)]
fn report(tracker: &VoteTracker2, votes: Votes, validators: &&Users) {
    let Some(claim) = votes.agreed.as_ref().ok() else { return };
    let Some(voted) = voters(&votes, claim) else { return };
    missing(tracker, &voted, validators);
}

#[inline(never)]
pub fn prune(tracker: &mut VoteTracker2, cutoff: u64, validators: &&Users, _flag: bool) -> Vec<u64> {
    let kept = tracker.votes.split_off(&cutoff);
    let removed = std::mem::replace(&mut tracker.votes, kept);
    let mut out = Vec::with_capacity(removed.len());
    for (height, votes) in removed {
        report(tracker, votes, validators);
        out.push(height);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};

    fn mk_votes(agreed: Result<Hash, ()>, signers: &[Address]) -> Votes {
        let mut users_vd = VecDeque::new();
        for a in signers {
            users_vd.push_back((*a, Signature([0; 9])));
        }
        let voters = Voters {
            signers: L1Map::new(),
            users: L1Map::from_deque(users_vd),
        };
        let mut by_claim = VecDeque::new();
        if let Ok(h) = agreed {
            by_claim.push_back((h, voters));
        }
        Votes {
            by_claim: L1Map::from_deque(by_claim),
            agreed,
        }
    }

    #[test]
    fn prune_removes_below_cutoff_in_order() {
        let a1 = [1u8; 20];
        let a2 = [2u8; 20];
        let h1 = [0x11u8; 32];
        let mut vd = VecDeque::new();
        vd.push_back((5u64, mk_votes(Ok(h1), &[a1])));
        vd.push_back((10u64, mk_votes(Err(()), &[])));
        vd.push_back((20u64, mk_votes(Ok(h1), &[a1, a2])));
        let mut tracker = VoteTracker2 {
            head: [0; 3],
            votes: L1Map::from_deque(vd),
            share: Share(0.5),
            second_fraction: 0.7,
        };
        let mut vals = Users::new();
        vals.insert(a1);
        vals.insert(a2);
        let removed = prune(&mut tracker, 10, &&vals, false);
        assert_eq!(removed, vec![5]);
        assert_eq!(tracker.votes.len(), 2);
        let removed2 = prune(&mut tracker, 100, &&vals, false);
        assert_eq!(removed2, vec![10, 20]);
        assert_eq!(tracker.votes.len(), 0);
    }

    #[test]
    fn prune_tree_form_and_boundary() {
        let mut tm = BTreeMap::new();
        for h in 1u64..=40 {
            tm.insert(h, mk_votes(Err(()), &[]));
        }
        let mut tracker = VoteTracker2 {
            head: [0; 3],
            votes: L1Map::from_tree(tm),
            share: Share(0.5),
            second_fraction: 0.0,
        };
        let vals = Users::new();
        assert!(prune(&mut tracker, 1, &&vals, false).is_empty());
        assert_eq!(tracker.votes.len(), 40);
        let removed = prune(&mut tracker, 35, &&vals, false);
        assert_eq!(removed, (1u64..35).collect::<Vec<_>>());
        assert_eq!(tracker.votes.len(), 6);
    }
}
