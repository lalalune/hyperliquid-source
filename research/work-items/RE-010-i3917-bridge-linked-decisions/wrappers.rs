#[no_mangle]
pub fn vote_deposit(
    t: &mut DepositVotes,
    key: &EventKey,
    report: &Payload,
    voter: &Signers<Digest, Address>,
    validators: &Sets,
    members: &&BTreeSet<Address>,
) -> Option<(EventKey, Payload)> {
    a368d380(t, key, report, voter, validators, members).map(|entry| (*key, entry.2))
}

use super::*;

use decision::{vote, VoteTable};
type First = L1Map<Digest, ()>;
type Second = L1Map<NoVoter, ()>;
pub type Voter = Signers<Digest, NoVoter>;

impl VoteTable for SetVotes {
    type Key = u64;
    type Value = ();
    type Voter = Voter;
    type History = Sets;
    type First = First;
    type Second = Second;
    #[inline(always)]
    fn record(
        &mut self,
        k: &u64,
        _: &(),
        w: &Voter,
        h: &Sets,
        n: u64,
    ) -> Option<(First, Second, ())> {
        a368b9d0(self, *k, w, h, n)
    }
}

impl VoteTable for FinalVotes {
    type Key = WithdrawKey;
    type Value = Digest;
    type Voter = Voter;
    type History = Sets;
    type First = First;
    type Second = Second;
    #[inline(always)]
    fn record(
        &mut self,
        k: &WithdrawKey,
        v: &Digest,
        w: &Voter,
        h: &Sets,
        n: u64,
    ) -> Option<(First, Second, Digest)> {
        a368c5b0(self, k, v, w, h, n)
    }
}

#[no_mangle]
pub fn vote_epoch(t: &mut SetVotes, k: u64, w: &Voter, h: &Sets, n: u64) -> Option<(u64, ())> {
    vote(t, &k, &(), w, h, n)
}

#[no_mangle]
pub fn vote_withdrawal(
    t: &mut FinalVotes,
    k: &WithdrawKey,
    v: &Digest,
    w: &Voter,
    h: &Sets,
    n: u64,
) -> Option<(WithdrawKey, Digest)> {
    vote(t, k, v, w, h, n)
}
