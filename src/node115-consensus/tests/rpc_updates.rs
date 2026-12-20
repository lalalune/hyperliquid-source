//! Ownership around worker 0x4faf9c0. Inject an unwind at each callback
//! from the first time read until the selected store takes the value.
use node115_consensus::{
    rpc_prefix::Key,
    rpc_updates::{self, Stores, Update},
};
use std::{
    future::Future,
    panic::{AssertUnwindSafe, catch_unwind},
    pin::pin,
    sync::{Arc, Mutex},
    task::{Context, Waker},
};

#[derive(Clone)]
struct Events {
    stop: &'static str,
    log: Arc<Mutex<Vec<&'static str>>>,
}

impl Events {
    fn record(&self, site: &'static str) {
        self.log.lock().unwrap().push(site);
        if self.stop == site {
            panic!("stop at {site}");
        }
    }
}

struct Value(Events);
impl Drop for Value {
    fn drop(&mut self) {
        self.0.record("release");
    }
}

impl Stores<Value, Value> for Events {
    fn transaction_count(&self) -> usize {
        self.record("read tx");
        7
    }
    fn block_count(&self) -> usize {
        self.record("read block");
        41
    }
    fn store_transaction(&self, key: Key, _tx: Arc<Value>) {
        assert_eq!(key, [5; 32]);
        self.record("tx");
    }
    fn store_block(&self, key: Key, _block: Box<Value>) {
        assert_eq!(key, [6; 32]);
        self.record("block");
    }
}

#[test]
fn a_failing_callback_releases_one_value_and_stops_the_worker() {
    for branch in ["tx", "block"] {
        let calls = ["clock", "read tx", "read block", "report", branch];
        for (i, &stop) in calls.iter().enumerate() {
            let events = Events {
                stop,
                log: Arc::default(),
            };
            let value = Value(events.clone());
            let mut item = Some(if branch == "tx" {
                Update::Transaction([5; 32], Arc::new(value))
            } else {
                Update::Block([6; 32], Box::new(value))
            });
            let next = async move || Some(item.take().expect("second receive after unwind"));
            let mut future = pin!(rpc_updates::run(
                next,
                events.clone(),
                || {
                    events.record("clock");
                    true
                },
                |row| {
                    assert_eq!(
                        row,
                        (
                            "Rpc store size stats",
                            [("tx_hash_to_tx", 7), ("block_hash_to_signed_block", 41)]
                        )
                    );
                    events.record("report");
                },
            ));
            let mut cx = Context::from_waker(Waker::noop());
            let err = catch_unwind(AssertUnwindSafe(|| future.as_mut().poll(&mut cx))).unwrap_err();
            assert_eq!(
                err.downcast_ref::<String>().unwrap(),
                &format!("stop at {stop}")
            );
            let mut expected = calls[..=i].to_vec();
            expected.push("release");
            assert_eq!(*events.log.lock().unwrap(), expected);
        }
    }
}
