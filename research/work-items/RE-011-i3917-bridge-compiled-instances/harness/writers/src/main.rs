use vt_probe::*;
fn mk<P, K, V, A, B, S>(hsc: P) -> VoteTrackerInner<P, K, V, A, B, S> { VoteTrackerInner { name: String::new(), hsc, i: L1Map::Small(Default::default()) } }
fn q() -> HardQuorum { HardQuorum { q: 0.0, i: 0.0 } }
fn main() {
    let (a, b): (WithdrawalSignatures, WithdrawalFinalized) = (mk(ColdHardQuorumPolicy), mk(ColdHardQuorumPolicy));
    let (c, d): (SetSignatures, SetFinalized) = (mk(ColdHardQuorumPolicy), mk(ColdHardQuorumPolicy));
    let (e, f, g): (L1HashSignatures, AppHashSignatures, EpochVote) = (mk(q()), mk(q()), mk(q()));
    let named = enc(&a).len() + enc(&b).len() + enc(&c).len() + enc(&d).len() + enc(&e).len() + enc(&f).len() + enc(&g).len();
    let plain = enc_c(&a).len() + enc_c(&b).len() + enc_c(&c).len() + enc_c(&d).len() + enc_c(&e).len() + enc_c(&f).len() + enc_c(&g).len();
    let keys = std::hint::black_box(Vec::<UserAndNonce>::new());
    let pairs = std::hint::black_box(Vec::<(UserAndNonce, u64)>::new());
    std::process::exit((named + plain + enc(&keys).len() + enc(&pairs).len()) as i32);
}
