use vt_probe::*;
fn mk<K, V, A, B, S>() -> VoteTrackerInner<NoopHardQuorumPolicy, K, V, A, B, S> {
    VoteTrackerInner { name: String::new(), hsc: NoopHardQuorumPolicy, i: L1Map::Small(Default::default()) }
}
fn main() {
    let a: Ws = mk();
    let b: Wf = mk();
    let c: Vs = mk();
    let d: Vf = mk();
    let e: Ds = VoteTrackerInner { name: String::new(), hsc: HardQuorumPolicy { q: 0.0, i: 0.0 }, i: L1Map::Small(Default::default()) };
    let n = payloads([0; 20], std::env::args().count() as u64) + enc(&a).len() + enc(&b).len() + enc(&c).len() + enc(&d).len() + enc_c(&a).len() + enc_c(&c).len() + enc(&e).len() + enc_c(&e).len();
    std::process::exit(n as i32);
}
