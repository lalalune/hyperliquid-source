use node115_claim_rewards::WriterSlot;

fn sample(seconds: u32) -> [u8; 12] {
    let mut now = [255; 12];
    now[4..8].copy_from_slice(&seconds.to_le_bytes());
    now
}

#[test]
fn transitions() {
    let mut slot = WriterSlot {
        backend: (),
        period: u32::MAX,
        flags: [1, 0],
    };
    assert!(slot.rotation(sample(3599), |_, _| panic!()).is_none());
    for (s, h) in [(3600, 1), (89999, 24), (0, 0)] {
        slot = slot
            .rotation(sample(s), |d, x| assert_eq!((d, x), (u32::MAX, Some(h))))
            .unwrap();
        assert_eq!(slot.flags, [1, h]);
    }
    slot.flags = [0, 23];
    slot.period = 1;
    let daily = slot
        .rotation(sample(u32::MAX), |_, h| assert_eq!(h, None))
        .unwrap();
    assert!(daily.rotation(sample(0), |_, _| panic!()).is_none());
}

#[test]
fn rejects_before_day_change() {
    let slot = WriterSlot {
        backend: (),
        period: 1,
        flags: [1, 0],
    };
    for seconds in [90000, 921599, 921600, u32::MAX] {
        let built = std::cell::Cell::new(false);
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                || slot.rotation(sample(seconds), |_, _| built.set(true))
            ))
            .is_err()
        );
        assert!(!built.get());
    }
}
