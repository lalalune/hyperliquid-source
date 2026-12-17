use node115_digest_reference_handoff::timer::*;
use std::{
    cell::Cell,
    collections::BTreeMap,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::LazyLock,
};

#[test]
fn only_live_rows_force_the_shared_value() {
    for fail in [false, true] {
        let calls = Cell::new(0);
        let cell = LazyLock::new(|| {
            calls.set(calls.get() + 1);
            assert!(!fail);
            [9u64; 3]
        });
        let mut producer = PendingProducer {
            pending: PendingStorage::Tree(Default::default()),
            watermark: 7,
            match_word: 0x101,
        };
        let mut history = BTreeMap::from([(0, ()), (1, ()), (50001, ())]);
        let now = Clock(20, 1, 0);
        assert_eq!(
            producer.apply_selected_lazy(&mut history, 50001, now, [], || {
                LazyLock::force(&cell);
            }),
            Some(0)
        );
        assert_eq!(calls.get(), 0);
        for height in [50001, u64::MAX] {
            let result = catch_unwind(AssertUnwindSafe(|| {
                producer.apply_selected_lazy(&mut history, 50001, now, [height, 2], || {
                    LazyLock::force(&cell);
                })
            }));
            assert_eq!(calls.get(), 1);
            assert_eq!(producer.watermark, height);
            if fail {
                assert!(result.is_err());
                assert_eq!(producer.match_word, 0x101);
                assert!(matches!(&producer.pending,PendingStorage::Tree(t) if t.is_empty()));
                assert_eq!(history.len(), 3);
            } else {
                assert_eq!(result.unwrap(), Some(2));
                assert_eq!(producer.match_word, 1);
                let first = height == 50001;
                assert!(
                    matches!(producer.pending,PendingStorage::Ring{len,..} if len==if first {2} else {3})
                );
                assert_eq!(history.len(), if first { 2 } else { 0 });
            }
        }
    }
}
