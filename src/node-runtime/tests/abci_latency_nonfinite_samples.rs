use node_runtime::stream_msg::AbciLatencySampler;

#[test]
fn record_ms_ignores_non_finite_and_negative_samples() {
    let mut sampler = AbciLatencySampler::new(3);
    sampler.record_ms(f64::NAN);
    sampler.record_ms(f64::INFINITY);
    sampler.record_ms(f64::NEG_INFINITY);
    sampler.record_ms(-1.0);
    assert!(sampler.is_empty());
    assert_eq!(sampler.len(), 0);
    assert_eq!(sampler.mean_ms(), None);

    sampler.record_ms(10.0);
    sampler.record_ms(20.0);
    sampler.record_ms(f64::NAN);
    sampler.record_ms(f64::INFINITY);
    sampler.record_ms(-5.0);
    assert_eq!(sampler.len(), 2);
    assert_eq!(sampler.mean_ms(), Some(15.0));

    // Zero latency is valid and finite.
    sampler.record_ms(0.0);
    assert_eq!(sampler.len(), 3);
    assert_eq!(sampler.mean_ms(), Some(10.0));
}
