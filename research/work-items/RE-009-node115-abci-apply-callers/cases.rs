use super::*;
use std::panic::{AssertUnwindSafe, catch_unwind};

thread_local! { static DROPS: Cell<u32> = const { Cell::new(0) }; }

fn payload() -> Input {
    let action = Action {
        release: |words| {
            assert_eq!(words, &[8, 13]);
            DROPS.set(DROPS.get() + 1);
        },
        opaque: [8, 13],
    };
    Input(vec![action], 23)
}

fn accept(state: &mut u64, input: Input) -> Output {
    assert!(FLAG.get());
    assert_eq!(input.0.len(), 1);
    *state += input.1;
    [*state; 32]
}

#[test]
fn normal_and_reentrant_apply_clear_the_flag() {
    for was_set in [false, true] {
        DROPS.set(0);
        FLAG.set(was_set);
        let mut engine = Engine {
            callback: accept,
            state: 7,
        };
        let result = apply(Job {
            payload: payload(),
            engine: &mut engine,
        });
        assert_eq!(result, [30; 32]);
        assert_eq!(engine.state, 30);
        assert!(!FLAG.get());
        assert_eq!(DROPS.get(), 1);
    }
}

#[test]
fn callee_unwind_clears_the_flag_without_releasing_input_twice() {
    for was_set in [false, true] {
        DROPS.set(0);
        FLAG.set(was_set);
        let mut engine = Engine {
            callback: |_, _| {
                assert!(FLAG.get());
                std::panic::panic_any(37u64)
            },
            state: 7,
        };
        let err = catch_unwind(AssertUnwindSafe(|| {
            apply(Job {
                payload: payload(),
                engine: &mut engine,
            })
        }))
        .unwrap_err();
        assert_eq!(err.downcast_ref::<u64>(), Some(&37));
        assert!(!FLAG.get());
        assert_eq!(DROPS.get(), 1);
    }
}

#[test]
fn nested_return_clears_instead_of_restoring() {
    let mut engine = Engine {
        callback: |_, _| {
            assert!(FLAG.get());
            let mut nested = Engine {
                callback: accept,
                state: 5,
            };
            let value = apply(Job {
                payload: payload(),
                engine: &mut nested,
            });
            assert!(!FLAG.get());
            value
        },
        state: 0,
    };
    assert!(!FLAG.get());
    DROPS.set(0);
    let value = apply(Job {
        payload: payload(),
        engine: &mut engine,
    });
    assert_eq!(value, [28; 32]);
    assert!(!FLAG.get());
    assert_eq!(DROPS.get(), 2);
}
