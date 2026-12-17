//! Offline negative controls. Only the local projection runs.
use super::{DbKind, Hub, RocksDbShard, STATIC_CONFIG, route};
use std::panic::{self, AssertUnwindSafe};
use std::sync::Arc;

fn expect_panic(f: impl FnOnce(), message: &str) {
    let old = panic::take_hook();
    panic::set_hook(Box::new(|_| {}));
    let result = panic::catch_unwind(AssertUnwindSafe(f));
    panic::set_hook(old);
    let error = result.expect_err("route unexpectedly returned");
    let text = error
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| error.downcast_ref::<&str>().copied());
    assert_eq!(text, Some(message));
}

fn exercise<const N: usize>(hub: &mut Hub) {
    let mut missing = 0;
    let mut duplicates = 0;
    for kind in DbKind::ALL {
        let shard = [
            RocksDbShard::Exchange,
            RocksDbShard::Rpc,
            RocksDbShard::EvmState,
        ][kind.shard_id() as usize];
        let handle = hub.handles.remove(&shard).unwrap();
        expect_panic(|| drop(route::<N>(kind, hub)), "no entry found for key");
        missing += 1;
        assert_eq!(Arc::strong_count(&handle), 1);
        assert!(hub.handles.insert(shard, handle).is_none());
        if let Some(name) = kind.dhs_writer_name(STATIC_CONFIG.aws_name as u8) {
            let held = route::<N>(kind, hub);
            let message = format!("Singleton already created: {}/hl/data/{name}", hub.home);
            expect_panic(|| drop(route::<N>(kind, hub)), &message);
            duplicates += 1;
            assert_eq!(Arc::strong_count(&hub.handles[&shard]), 2);
            drop(held);
            assert_eq!(Arc::strong_count(&hub.handles[&shard]), 1);
            drop(route::<N>(kind, hub));
        }
        assert!(hub.handles.values().all(|db| Arc::strong_count(db) == 1));
    }
    println!(
        "stride {} missing {missing} duplicate {duplicates}",
        4 * (N + 4)
    );
}

pub(super) fn check(hub: &mut Hub) {
    exercise::<8>(hub);
    exercise::<5>(hub);
    exercise::<14>(hub);
    exercise::<4>(hub);
}
