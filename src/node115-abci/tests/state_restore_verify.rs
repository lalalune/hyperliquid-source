use std::cell::RefCell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;

use node115_abci::state::restore::{
    ABCI_STATE_TAG, POST_RESTORE_MARKER, RestoreRequest, RestoreRuntime, restore_verified_state,
};

#[derive(Clone, Debug, Default)]
struct Trace {
    events: Rc<RefCell<Vec<String>>>,
}

impl Trace {
    fn push(&self, s: impl Into<String>) {
        self.events.borrow_mut().push(s.into());
    }
    fn snapshot(&self) -> Vec<String> {
        self.events.borrow().clone()
    }
}

struct TrackedFound {
    label: String,
    trace: Trace,
}

impl Drop for TrackedFound {
    fn drop(&mut self) {
        self.trace.push(format!("drop:found:{}", self.label));
    }
}

struct TrackedCtx {
    trace: Trace,
}

impl Drop for TrackedCtx {
    fn drop(&mut self) {
        self.trace.push("drop:ctx");
    }
}

struct TrackedState {
    field_10: u64,
    field_18: u64,
    field_20: u64,
    height: u64,
    field_30: u64,
    c_staking_68: u64,
    sub_ed8_20: u64,
    scheduled_freeze: u64,
    field_39b0: u8,
    lhvt_seal: u16,
    advt_seal: u16,
    mutate_field_30_in_c_staking: Option<u64>,
    panic_in_reset: bool,
    trace: Trace,
}

impl Drop for TrackedState {
    fn drop(&mut self) {
        self.trace.push("drop:state");
    }
}

thread_local! {
    static TEST_CFG: RefCell<TestConfig> = RefCell::new(TestConfig::default());
}

#[derive(Default)]
struct TestConfig {
    trace: Trace,
    found: Option<String>,
    fail_resolve: bool,
    fail_load: bool,
    state_height: u64,
    state_field_18: u64,
    state_field_30: u64,
    mutate_field_30_in_c_staking: Option<u64>,
    panic_in_reset: bool,
}

struct MockRuntime;

impl RestoreRuntime for MockRuntime {
    type Found = TrackedFound;
    type LoadContext = TrackedCtx;
    type State = TrackedState;
    type Error = &'static str;

    fn ensure_config_initialized() {
        TEST_CFG.with(|c| c.borrow().trace.push("config:init"));
    }

    fn find_checkpoint(dir: &String, height: u64) -> Option<Self::Found> {
        TEST_CFG.with(|c| {
            let c = c.borrow();
            c.trace.push(format!("find:{dir}:{height}"));
            c.found.as_ref().map(|label| TrackedFound {
                label: label.clone(),
                trace: c.trace.clone(),
            })
        })
    }

    fn resolve_state_tag(tag: &&str) -> String {
        TEST_CFG.with(|c| {
            let c = c.borrow();
            c.trace.push(format!("resolve:{tag}"));
            if c.fail_resolve {
                panic!("resolve_failed");
            }
            format!("resolved/{tag}")
        })
    }

    fn load_state(
        tag: &str,
        found: Self::Found,
        ctx: Self::LoadContext,
    ) -> Result<Box<Self::State>, Self::Error> {
        TEST_CFG.with(|c| {
            let c = c.borrow();
            c.trace.push(format!("load:{tag}:{}", found.label));
            drop(ctx);
            drop(found);
            if c.fail_load {
                return Err("loader_err");
            }
            Ok(Box::new(TrackedState {
                field_10: 0,
                field_18: c.state_field_18,
                field_20: 0,
                height: c.state_height,
                field_30: c.state_field_30,
                c_staking_68: 0,
                sub_ed8_20: 0,
                scheduled_freeze: 999,
                field_39b0: 0,
                lhvt_seal: 0x0101,
                advt_seal: 0x0101,
                mutate_field_30_in_c_staking: c.mutate_field_30_in_c_staking,
                panic_in_reset: c.panic_in_reset,
                trace: c.trace.clone(),
            }))
        })
    }

    fn persisted_height(state: &Self::State) -> u64 {
        state.height
    }

    fn apply_post_restore_resets(state: &mut Self::State, height: u64) {
        state.field_10 = height;
        state.field_18 = state.field_18.saturating_add(1);
        let t = state.field_30;
        state.field_20 = t;
        state.scheduled_freeze = 0;
        state.c_staking_68 = t;
        state.trace.push(format!("c_staking1:{t}"));
        if let Some(updated) = state.mutate_field_30_in_c_staking {
            state.field_30 = updated;
        }
        state.trace.push("c_staking2");
        if state.panic_in_reset {
            panic!("reset_panic");
        }
        let t2 = state.field_30;
        state.sub_ed8_20 = t2;
        state.trace.push(format!("sub_ed8:{t2}"));
        state.trace.push("sub_40c0");
        state.lhvt_seal = 0;
        state.advt_seal = 0;
        state.field_39b0 = POST_RESTORE_MARKER;
    }
}

#[test]
fn restore_success_applies_exact_resets_and_saturates_counter() {
    let trace = Trace::default();
    TEST_CFG.with(|c| {
        *c.borrow_mut() = TestConfig {
            trace: trace.clone(),
            found: Some("cp-42".to_string()),
            state_height: 42,
            state_field_18: u64::MAX,
            state_field_30: 1000,
            mutate_field_30_in_c_staking: Some(2000),
            ..Default::default()
        };
    });

    let state = restore_verified_state::<MockRuntime>(
        RestoreRequest {
            dir: "/data/cp".to_string(),
            height: 42,
        },
        TrackedCtx {
            trace: trace.clone(),
        },
    );

    assert_eq!(state.field_10, 42);
    assert_eq!(state.field_18, u64::MAX);
    assert_eq!(state.field_20, 1000);
    assert_eq!(state.c_staking_68, 1000);
    assert_eq!(state.sub_ed8_20, 2000);
    assert_eq!(state.scheduled_freeze, 0);
    assert_eq!(state.lhvt_seal, 0);
    assert_eq!(state.advt_seal, 0);
    assert_eq!(state.field_39b0, POST_RESTORE_MARKER);
    assert_eq!(
        trace.snapshot(),
        vec![
            "config:init",
            "find:/data/cp:42",
            &format!("resolve:{ABCI_STATE_TAG}"),
            "load:resolved/abci_state:cp-42",
            "drop:ctx",
            "drop:found:cp-42",
            "c_staking1:1000",
            "c_staking2",
            "sub_ed8:2000",
            "sub_40c0",
        ]
    );
}

#[test]
fn missing_checkpoint_panics_and_drops_ctx() {
    let trace = Trace::default();
    TEST_CFG.with(|c| {
        *c.borrow_mut() = TestConfig {
            trace: trace.clone(),
            found: None,
            ..Default::default()
        };
    });

    let err = catch_unwind(AssertUnwindSafe(|| {
        restore_verified_state::<MockRuntime>(
            RestoreRequest {
                dir: "/missing".to_string(),
                height: 7,
            },
            TrackedCtx {
                trace: trace.clone(),
            },
        )
    }));
    assert!(err.is_err());
    assert_eq!(
        trace.snapshot(),
        vec!["config:init", "find:/missing:7", "drop:ctx"]
    );
}

#[test]
fn resolve_panic_drops_found_then_ctx() {
    let trace = Trace::default();
    TEST_CFG.with(|c| {
        *c.borrow_mut() = TestConfig {
            trace: trace.clone(),
            found: Some("cp-7".to_string()),
            fail_resolve: true,
            ..Default::default()
        };
    });

    let err = catch_unwind(AssertUnwindSafe(|| {
        restore_verified_state::<MockRuntime>(
            RestoreRequest {
                dir: "/data".to_string(),
                height: 7,
            },
            TrackedCtx {
                trace: trace.clone(),
            },
        )
    }));
    assert!(err.is_err());
    assert_eq!(
        trace.snapshot(),
        vec![
            "config:init",
            "find:/data:7",
            "resolve:abci_state",
            "drop:found:cp-7",
            "drop:ctx",
        ]
    );
}

#[test]
fn loader_err_and_height_mismatch_and_reset_panic_clean_up_state() {
    for (fail_load, state_height, panic_in_reset, expect_state_drop) in [
        (true, 10, false, false),
        (false, 99, false, true),
        (false, 10, true, true),
    ] {
        let trace = Trace::default();
        TEST_CFG.with(|c| {
            *c.borrow_mut() = TestConfig {
                trace: trace.clone(),
                found: Some("cp-10".to_string()),
                fail_load,
                state_height,
                panic_in_reset,
                ..Default::default()
            };
        });
        let err = catch_unwind(AssertUnwindSafe(|| {
            restore_verified_state::<MockRuntime>(
                RestoreRequest {
                    dir: "/data".to_string(),
                    height: 10,
                },
                TrackedCtx {
                    trace: trace.clone(),
                },
            )
        }));
        assert!(err.is_err());
        assert_eq!(
            trace.snapshot().iter().any(|e| e == "drop:state"),
            expect_state_drop
        );
    }
}
