use node115_consensus::HeartbeatTracker;

#[test]
fn heartbeat_tracker_new_sanitizes_nan_ema_alpha() {
    let mut tracker = HeartbeatTracker::new(f64::NAN);
    assert!(tracker.ema_alpha.is_finite());
    assert!((0.0..=1.0).contains(&tracker.ema_alpha));

    let v = [1u8; 20];
    tracker.record_heartbeat(v, 100, 20.0);
    tracker.record_heartbeat(v, 110, 40.0);

    let snap = tracker.active_latency_ema_snapshot(110);
    let ema = snap[&v];
    assert!(ema.is_finite(), "EMA became non-finite: {ema}");
    assert!((20.0..=40.0).contains(&ema), "EMA out of sample range: {ema}");
}
