//! Exercise the source probe on either side of each 32-slot boundary.
use std::sync::Arc;
use tokio::sync::mpsc::{channel, error::TrySendError};

#[test]
fn one_owner_per_queue_entry_and_none_after_drop() {
    let frame = Arc::new(String::from("queue"));
    for capacity in [1, 31, 32, 33, 63, 64, 65] {
        let (tx, mut rx) = channel(capacity);
        let make = |i: usize| msg::Msg(frame.clone(), i as u64, 999_999_999 - i as u32);
        for i in 0..capacity {
            assert!(tx.try_send(make(i)).is_ok());
        }
        assert!(matches!(tx.try_send(make(capacity)), Err(TrySendError::Full(_))));
        assert_eq!(Arc::strong_count(&frame), 1 + capacity);
        for i in 0..(2 * capacity) {
            let msg::Msg(data, seconds, nanos) = rx.try_recv().unwrap();
            assert!(Arc::ptr_eq(&data, &frame));
            assert_eq!((seconds, nanos), (i as u64, 999_999_999 - i as u32));
            drop(data);
            assert_eq!(Arc::strong_count(&frame), capacity);
            assert!(tx.try_send(make(i + capacity)).is_ok());
        }
        drop(rx);
        assert!(matches!(tx.try_send(make(0)), Err(TrySendError::Closed(_))));
        assert_eq!(Arc::strong_count(&frame), 1);
    }
}
