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
