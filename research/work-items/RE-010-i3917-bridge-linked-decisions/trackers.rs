#[no_mangle]
#[inline(never)]
fn a368b9d0(
    t: &mut SetVotes,
    k: u64,
    s: &Voter,
    q: &Sets,
    _n: u64,
) -> Option<(L1Map<Digest, ()>, L1Map<NoVoter, ()>, ())> {
    t.add(&k, &(), *s, &(), q, &())
}
#[no_mangle]
#[inline(never)]
fn a368e2e0(
    t: &mut SetSignatures,
    k: u64,
    s: Signers<Digest, NoVoter>,
    v: &Signature,
    q: &Sets,
) -> Option<(L1Map<Digest, Signature>, L1Map<NoVoter, Signature>, ())> {
    t.add(&k, &(), s, v, q, &())
}
#[no_mangle]
#[inline(never)]
fn a368acd0(
    t: &mut WithdrawSignatures,
    k: WithdrawKey,
    d: Payload,
    s: Signers<Digest, NoVoter>,
    v: &Signature,
    q: &Sets,
) -> Option<(L1Map<Digest, Signature>, L1Map<NoVoter, Signature>, Payload)> {
    t.add(&k, &d, s, v, q, &())
}
#[no_mangle]
#[inline(never)]
fn a368d380(
    t: &mut DepositVotes,
    k: &EventKey,
    d: &Payload,
    s: &Signers<Digest, Address>,
    q: &Sets,
    m: &&BTreeSet<Address>,
) -> Option<(L1Map<Digest, ()>, L1Map<Address, ()>, Payload)> {
    t.add(k, d, *s, &(), q, m)
}
type FinalVotes = Tracker<WithdrawKey, Digest, Digest, NoVoter, (), ()>;

#[no_mangle]
#[inline(never)]
fn a368c5b0(
    tracker: &mut FinalVotes,
    key: &WithdrawKey,
    value: &Digest,
    signer: &Voter,
    sets: &Sets,
    _n: u64,
) -> Option<(L1Map<Digest, ()>, L1Map<NoVoter, ()>, Digest)> {
    tracker.add(key, value, *signer, &(), sets, &())
}
