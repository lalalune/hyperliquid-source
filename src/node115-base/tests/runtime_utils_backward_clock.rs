use node115_base::runtime_utils::{DataCache, SlackAlertThrottle};

#[test]
fn data_cache_and_alert_throttle_handle_backward_clock_step() {
    let mut cache = DataCache::new(500);
    cache.insert("price", 42u64, 10_000);
    assert_eq!(cache.get_fresh(&"price", 10_500), Some(&42));
    assert_eq!(cache.get_fresh(&"price", 10_501), None);
    // Backward wall-clock step must expire future-dated entries instead of treating them as age 0.
    assert_eq!(cache.get_fresh(&"price", 9_999), None);
    assert_eq!(cache.get_fresh(&"price", 1_000), None);

    let mut throttle = SlackAlertThrottle::new(1_000);
    assert!(throttle.should_send("oom", 10_000));
    assert!(!throttle.should_send("oom", 10_500));
    // Backward wall-clock step must not silence alerts until the old clock catches up;
    // it should allow sending and re-anchor the throttle to the new clock.
    assert!(throttle.should_send("oom", 5_000));
    assert!(!throttle.should_send("oom", 5_500));
    assert!(throttle.should_send("oom", 6_000));
}
