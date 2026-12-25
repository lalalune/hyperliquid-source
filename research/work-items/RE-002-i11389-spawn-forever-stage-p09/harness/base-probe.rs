/// RE-002 #11389 build device (not node source): a non-generic, exported drop of `Arc<WakeState>`, so that
/// `Arc<WakeState>::drop_slow` is instantiated and exported by this crate as in node #115, where every call to it
/// (0x15c33c0) goes through the GOT slot 0x64dfe10, including the waker drop adapter 0x15e94c0.
pub fn release_wake_state_probe(n: u64) -> u64 {
    let state = Arc::new(WakeState {
        metrics: Metrics::shared(),
        started: Instant::now(),
        wake_ns: n.into(),
        parent: AtomicWaker::new(),
    });
    let v = state.wake_ns.load(Relaxed);
    drop(state);
    v
}

