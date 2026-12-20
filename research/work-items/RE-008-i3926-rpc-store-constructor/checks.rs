//! Only the constructed probe runs here. Inject failures at the external
//! lock and launch boundaries. No worker runtime or file writer is started.
use super::*;
use std::cell::RefCell;
use std::sync::{atomic::Ordering, Weak};
use std::task::{Context, Poll, Waker};

thread_local! {
    static EVENTS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
    static WORKER: RefCell<Option<Job>> = const { RefCell::new(None) };
    static COUNTER: RefCell<Weak<Counter>> = const { RefCell::new(Weak::new()) };
}

fn event(phase: &'static str) {
    EVENTS.with_borrow_mut(|e| e.push(phase));
    if std::env::var("RPC_TEST_PHASE").as_deref() == Ok(phase) {
        panic!("stop at {phase}");
    }
}

#[no_mangle]
pub fn release(token: &mut Token) {
    event(if token.is_tx() {
        "release tx"
    } else {
        "release block"
    });
}

fn start<T>(config: Config<T>, site: &std::panic::Location<'_>, tx: bool) -> Shared<T> {
    assert_eq!(site.file(), "node/src/consensus/rpc.rs");
    assert_eq!(
        (site.line(), site.column()),
        if tx { (101, 37) } else { (102, 50) }
    );
    assert_eq!((config.limit, config.mode), (100_000, tx));
    assert!(config.queue.is_empty());
    assert!(matches!(config.items, L1Map::Small(ref rows) if rows.is_empty()));
    event(if tx { "tx" } else { "block" });
    Shared::empty(config.mode, config.limit)
}

pub fn start_tx(c: Config<Arc<Vec<u8>>>, site: &std::panic::Location<'_>) -> Tx {
    start(c, site, true)
}

pub fn start_block(c: Config<Header>, site: &std::panic::Location<'_>) -> Block {
    start(c, site, false)
}

pub fn at_channel(count: &Arc<Counter>) {
    COUNTER.set(Arc::downgrade(count));
    event("channel");
}

pub fn init_hook() {
    event("init");
}

pub fn launch_impl(label: &str, kind: u32, job: Job) {
    assert_eq!((label, kind), ("consensus rpc store", 1));
    assert_eq!(size_of_val(job.as_ref().get_ref()), 136);
    event("launch");
    assert!(WORKER.replace(Some(job)).is_none());
}

pub fn apply(stores: &Stores, owner: &Owner, gate: &mut Gate, item: Update) {
    assert_eq!(owner.0, "probe");
    assert_eq!((gate.0, gate.1), (60., 0));
    assert_eq!(counts(stores), (2, 2));
    assert!(matches!(item, Update::Tx(_, bytes) if *bytes == [1, 2, 3]));
    event("apply");
}

fn counts(stores: &Stores) -> (usize, usize) {
    (Arc::strong_count(&stores.0), Arc::strong_count(&stores.1))
}

fn exercise(phase: &str) {
    let owner = Arc::new(Owner("probe".into()));
    let result = std::panic::catch_unwind(|| construct(owner.clone()));
    let mut expected = vec!["tx", "block", "channel", "init", "launch"];
    if let Some(pos) = expected.iter().position(|s| *s == phase) {
        let reason = result.err().expect("missing injected unwind");
        assert_eq!(
            reason.downcast_ref::<String>().unwrap(),
            &format!("stop at {phase}")
        );
        expected.truncate(pos + 1);
        if pos >= 1 {
            expected.push("release tx");
        }
        if pos >= 2 {
            expected.push("release block");
        }
    } else {
        let (stores, send) = result.unwrap();
        let mut worker = WORKER.take().unwrap();
        assert_eq!(counts(&stores), (2, 2));
        assert_eq!(Arc::strong_count(&owner), 2);
        assert_eq!((send.2, send.3), ("rpc update", 5000));
        assert_eq!(
            (Arc::strong_count(&send.1), send.1.load(Ordering::Relaxed)),
            (2, 0)
        );
        if phase != "unpolled" {
            let mut cx = Context::from_waker(Waker::noop());
            assert!(worker.as_mut().poll(&mut cx).is_pending());
            if phase == "drain" {
                send.1.fetch_add(1, Ordering::Relaxed);
                let item = Update::Tx([0; 39], Arc::new(vec![1, 2, 3]));
                assert!(send.0.send(item).is_ok());
                assert!(worker.as_mut().poll(&mut cx).is_pending());
                assert_eq!(send.1.load(Ordering::Relaxed), 0);
                expected.push("apply");
                drop(send);
                assert_eq!(worker.as_mut().poll(&mut cx), Poll::Ready(()));
            }
        }
        drop(worker);
        assert_eq!(counts(&stores), (1, 1));
        drop(stores);
        expected.extend(["release tx", "release block"]);
    }
    assert!(WORKER.take().is_none());
    assert_eq!(Arc::strong_count(&owner), 1);
    assert!(COUNTER.take().upgrade().is_none());
    assert_eq!(EVENTS.take(), expected);
}

#[test]
fn construction_and_handoff() {
    let phases = [
        "tx",
        "block",
        "channel",
        "init",
        "launch",
        "unpolled",
        "suspended",
        "drain",
    ];
    if let Ok(phase) = std::env::var("RPC_TEST_PHASE") {
        assert!(phases.contains(&phase.as_str()));
        return exercise(&phase);
    }
    // An initialization panic poisons a Once. Each run needs a fresh instance.
    for phase in phases {
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .env("RPC_TEST_PHASE", phase)
            .output()
            .unwrap();
        assert!(result.status.success(), "{phase}: {result:?}");
        println!("passed {phase}");
    }
}
