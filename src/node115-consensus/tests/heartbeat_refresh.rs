use node115_consensus::heartbeat::{HeartbeatClass, HeartbeatRows, HeartbeatSample};
use node115_consensus::heartbeat_refresh::HeartbeatConfig;
use node115_time_producer::from_clock_read;

#[test]
fn failed_load_keeps_rows_and_allows_same_stamp_retry() {
    let old = from_clock_read(86399, 0).unwrap();
    let new = from_clock_read(86400, 0).unwrap();
    let mut config = HeartbeatConfig {
        threshold: 0.5,
        flag: false,
        last_loaded: old,
        load_error: Some("earlier"),
    };
    let rows = [(
        [7; 20],
        Some(HeartbeatSample {
            numerator: 3.0,
            denominator: 4.0,
            age_secs: 0.0,
        }),
    )];
    let actual = config
        .query(true, || Some(new), || Err("new"), rows)
        .unwrap();
    assert_eq!(
        actual,
        HeartbeatRows::Ring([([7; 20], HeartbeatClass::Ratio(0.75))].into())
    );
    assert_eq!(config.last_loaded, old);
    assert_eq!(config.load_error, Some("new"));
    assert!(!config.refresh(true, || None, || unreachable!()));
    assert_eq!(config.load_error, Some("new"));
    let retried = config
        .query(true, || Some(new), || Ok((0.25, true)), rows)
        .unwrap();
    assert_eq!(retried, HeartbeatRows::Ring(Default::default()));
    assert_eq!(config.last_loaded, new);
    assert_eq!(config.threshold, 0.25);
    assert!(config.flag);
    assert_eq!(config.load_error, None);
    assert!(!config.refresh(true, || Some(new), || unreachable!()));
}

#[test]
fn strict_order_and_lazy_providers() {
    let time = from_clock_read(42, 0).unwrap();
    let mut config = HeartbeatConfig {
        threshold: 0.0,
        flag: false,
        last_loaded: time,
        load_error: Some(()),
    };
    assert!(!config.refresh(false, || unreachable!(), || unreachable!()));
    assert!(!config.refresh(
        true,
        || Some(from_clock_read(41, 0).unwrap()),
        || unreachable!()
    ));
    assert!(config.refresh(
        true,
        || Some(from_clock_read(43, 0).unwrap()),
        || Ok((1.0, false))
    ));
    // Synthetic register boundaries outside the ordinary producer domain.
    for lane in 0..3 {
        let mut low = time;
        let mut high = time;
        match lane {
            0 => low.date.packed = -1,
            1 => high.seconds_of_day = 1 << 31,
            _ => high.nanoseconds = 1 << 31,
        }
        config.last_loaded = low;
        assert!(config.refresh(true, || Some(high), || Ok((2.0, false))));
        assert!(!config.refresh(true, || Some(low), || unreachable!()));
    }
}
