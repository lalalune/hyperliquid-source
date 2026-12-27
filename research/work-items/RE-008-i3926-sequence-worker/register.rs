#[track_caller]
#[inline(never)]
fn register(slot: &u64, event: Registration, mode: bool) {
    // The unprofiled route goes straight to the bounded insert.
    // Sampling and lock telemetry are not modeled.
    #[cfg(test)]
    {
        assert_eq!(event.tag, &(0, "tx_hash_to_seq_num insert"));
        assert!(!mode);
        assert_eq!((event.network.trace, event.network.sample), (0, 0));
        assert!(std::ptr::eq(slot, &event.network.profile[0]));
    }
    let sequence = *event.sequence;
    let mut map = event.network.entries.lock();
    if map.len() < 1_000_000 {
        map.insert(key_map::Key(*event.id), sequence);
    }
}
