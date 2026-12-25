use node115_claim_rewards::LedgerBackend;

#[test]
fn lazy_buffer_retry_and_reuse() {
    let mut backend = LedgerBackend::prepare("ledger".into(), |_| Ok::<_, ()>(()), || 2.5);
    let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        backend.buffer_mut(|_, _| Err("offline"));
    }));
    assert!(failure.is_err());
    assert!(backend.buffer.is_none());
    assert_eq!(backend.name, "ledger");
    let buffer = backend.buffer_mut(|name, options| {
        assert_eq!(name, "ledger");
        assert_eq!(options, [0, 0, 0, 0, 182, 1, 0, 0, 0, 0, 1, 0, 1, 0]);
        Ok::<_, &str>(42)
    });
    assert_eq!(buffer.0.capacity(), 16384);
    assert!(buffer.0.is_empty());
    assert!(!buffer.1);
    buffer.0.push(7);
    buffer.1 = true;
    assert_eq!(
        backend.buffer_mut::<&str>(|_, _| unreachable!()),
        &(vec![7], true, 42)
    );
    assert_eq!(backend.interval, 2.5);
    assert!(backend.last_flush.is_none());
}
