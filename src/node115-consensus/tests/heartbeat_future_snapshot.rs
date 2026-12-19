use node115_consensus::HeartbeatTracker;

#[test]
fn future_dated_heartbeat_is_not_in_active_snapshot() {
    let mut tracker = HeartbeatTracker::new(0.2);
    let validator = [7u8; 20];
    // Clock stepped back after the heartbeat was recorded: the entry is
    // ahead of `now`, outside the documented [now - 180s, now] window.
    tracker.record_heartbeat(validator, 5_000, 42.0);
    assert!(tracker.active_latency_ema_snapshot(1_000).is_empty());
    // It is not stale either, and enters the snapshot once time reaches it.
    assert!(tracker.stale_validators(1_000).is_empty());
    assert_eq!(tracker.active_latency_ema_snapshot(5_000)[&validator], 42.0);
}
