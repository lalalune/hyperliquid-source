use std::cell::RefCell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;

use node115_abci::state::save_link::{
    ABCI_LINK_STATE_TAG, SaveLinkInner, SaveLinkResult, SaveLinkRuntime, save_and_link_state,
};

#[derive(Default)]
struct Config {
    events: Rc<RefCell<Vec<String>>>,
    fail_ensure_dir: bool,
    fail_link: bool,
}

thread_local! {
    static CFG: RefCell<Config> = RefCell::new(Config::default());
}

struct MockState {
    height: u64,
}

#[derive(Debug)]
struct MockError(&'static str);

impl Drop for MockError {
    fn drop(&mut self) {
        CFG.with(|c| {
            c.borrow()
                .events
                .borrow_mut()
                .push(format!("drop:{}", self.0))
        });
    }
}

struct MockRuntime;

impl SaveLinkRuntime for MockRuntime {
    type State = MockState;
    type Error = MockError;

    fn state_height(state: &Self::State) -> u64 {
        state.height
    }

    fn periodic_fln_and_dir(height: u64) -> (String, String) {
        CFG.with(|c| c.borrow().events.borrow_mut().push(format!("pfd:{height}")));
        (
            format!("/data/periodic/{height}.rmp"),
            format!("/data/periodic/{height}"),
        )
    }

    fn resolve_state_tag(tag: &&str) -> String {
        CFG.with(|c| c.borrow().events.borrow_mut().push(format!("tag:{tag}")));
        format!("/data/latest/{tag}")
    }

    fn run_save_closure(
        _state: &&Self::State,
        slot: &mut u64,
        periodic_fln: &String,
        mode: u32,
    ) -> SaveLinkResult {
        assert_eq!(*slot, 0);
        assert_eq!(mode, 1);
        *slot = 7;
        CFG.with(|c| {
            c.borrow()
                .events
                .borrow_mut()
                .push(format!("save:{periodic_fln}:mode={mode}"))
        });
        SaveLinkResult {
            primary: "saved-primary".to_string(),
            inner: SaveLinkInner {
                secondary: "saved-secondary".to_string(),
                meta: 42,
            },
        }
    }

    fn ensure_dir_exists(dir: &str) -> Result<(), Self::Error> {
        CFG.with(|c| {
            let c = c.borrow();
            c.events.borrow_mut().push(format!("ensure_dir:{dir}"));
            if c.fail_ensure_dir {
                Err(MockError("mkdir_failed"))
            } else {
                Ok(())
            }
        })
    }

    fn link_file(periodic_fln: &str, fln: &str) -> Result<(), Self::Error> {
        CFG.with(|c| {
            let c = c.borrow();
            c.events
                .borrow_mut()
                .push(format!("link:{periodic_fln}->{fln}"));
            if c.fail_link {
                Err(MockError("link_failed"))
            } else {
                Ok(())
            }
        })
    }

    fn log_linked_state(desc: &str, periodic_fln: &String, fln: &String, height: u64) {
        CFG.with(|c| {
            c.borrow()
                .events
                .borrow_mut()
                .push(format!("log:{desc}:{periodic_fln}:{fln}:{height}"))
        });
    }
}

#[test]
fn save_and_link_ignores_link_error_and_logs_exact_order() {
    let events = Rc::new(RefCell::new(Vec::new()));
    CFG.with(|c| {
        *c.borrow_mut() = Config {
            events: events.clone(),
            fail_ensure_dir: false,
            fail_link: true,
        };
    });
    let st = MockState { height: 1234 };
    let st_ref = &st;
    let res = save_and_link_state::<MockRuntime>(&st_ref, "periodic");
    assert_eq!(res.primary, "saved-primary");
    assert_eq!(res.inner.secondary, "saved-secondary");
    assert_eq!(res.inner.meta, 42);
    assert_eq!(
        *events.borrow(),
        vec![
            "pfd:1234",
            &format!("tag:{ABCI_LINK_STATE_TAG}"),
            "save:/data/periodic/1234.rmp:mode=1",
            "ensure_dir:/data/periodic/1234",
            "link:/data/periodic/1234.rmp->/data/latest/abci_state",
            // #115 calls through the non-null result at 0x22ed34a before reporting.
            "drop:link_failed",
            "log:periodic:/data/periodic/1234.rmp:/data/latest/abci_state:1234",
        ]
    );
}

#[test]
fn ensure_dir_failure_panics_before_link_and_log() {
    let events = Rc::new(RefCell::new(Vec::new()));
    CFG.with(|c| {
        *c.borrow_mut() = Config {
            events: events.clone(),
            fail_ensure_dir: true,
            fail_link: false,
        };
    });
    let st = MockState { height: 99 };
    let st_ref = &st;
    let err = catch_unwind(AssertUnwindSafe(|| {
        save_and_link_state::<MockRuntime>(&st_ref, "periodic")
    }));
    assert!(err.is_err());
    assert_eq!(
        *events.borrow(),
        vec![
            "pfd:99",
            "tag:abci_state",
            "save:/data/periodic/99.rmp:mode=1",
            "ensure_dir:/data/periodic/99",
            "drop:mkdir_failed",
        ]
    );
}
