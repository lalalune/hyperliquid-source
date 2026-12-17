use vt_probe::*;
fn mk<K, V, A, B, S>() -> VoteTrackerInner<NoopHardQuorumPolicy, K, V, A, B, S> {
    VoteTrackerInner { name: String::new(), hsc: NoopHardQuorumPolicy, i: L1Map::Small(Default::default()) }
}
fn main() {
    let a: Ws = mk();
    let b: Wf = mk();
    let c: Vs = mk();
    let d: Vf = mk();
    let n = enc(&a).len() + enc(&b).len() + enc(&c).len() + enc(&d).len() + enc_c(&a).len() + enc_c(&c).len();
    std::process::exit(n as i32);
}
