use node115_consensus::HeartbeatTracker;

#[test]
fn invalid_initial_latency_does_not_seed_ema_with_zero() {
    for (idx, bad) in [f64::NAN, -5.0, f64::INFINITY, f64::NEG_INFINITY]
        .into_iter()
        .enumerate()
    {
        let mut tracker = HeartbeatTracker::new(0.2);
        let validator = [idx as u8 + 1; 20];

        tracker.record_heartbeat(validator, 100, bad);
        assert!(tracker.active_latency_ema_snapshot(100).is_empty());

        tracker.record_heartbeat(validator, 110, 100.0);
        let snap = tracker.active_latency_ema_snapshot(110);
        let ema = snap[&validator];
        assert!(
            (ema - 100.0).abs() < 1e-12,
            "bad initial sample {bad:?} poisoned first valid EMA: got {ema}, expected 100.0"
        );
        assert_eq!(tracker.validators[&validator].sample_count, 1);
    }
}
