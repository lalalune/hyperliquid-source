//! RE-009 #3923. Three apply wrappers share this native calling convention.
//! The delegated application and element drops remain boundaries.
use std::cell::Cell;

thread_local! { pub static FLAG: Cell<bool> = const { Cell::new(false) }; }

mod guard {
    use super::FLAG;

    pub struct InApply;

    impl Drop for InApply {
        fn drop(&mut self) {
            FLAG.set(false);
        }
    }
}

#[allow(dead_code)]
#[path = "../../../src/node115-base/src/build_mode.rs"]
mod build_mode;

pub type Output = [u64; 32];

// Only the element stride and the possibility of an unwinding drop matter.
struct Action {
    release: fn(&mut [u64; 2]),
    opaque: [u64; 2],
}

impl Drop for Action {
    fn drop(&mut self) {
        (self.release)(&mut self.opaque);
    }
}

#[repr(C)]
pub struct Input(Vec<Action>, u64);

pub struct Engine {
    callback: fn(&mut u64, Input) -> Output,
    state: u64,
}

#[inline(never)]
fn execute(engine: &mut Engine, input: Input) -> Output {
    (engine.callback)(&mut engine.state, input)
}

#[repr(C)]
pub struct Job<'a> {
    payload: Input,
    engine: &'a mut Engine,
}

const _: () = {
    assert!(size_of::<Action>() == 24);
    assert!(size_of::<Input>() == 32);
    assert!(std::mem::offset_of!(Job<'_>, engine) == 32);
    assert!(size_of::<Output>() == 256);
};

fn forward(payload: Input, engine: &mut Engine) -> Output {
    execute(engine, payload)
}

#[unsafe(no_mangle)]
#[inline(never)]
pub fn apply(job: Job<'_>) -> Output {
    if FLAG.replace(true) {
        FLAG.set(false);
        build_mode::cached_arguments();
        FLAG.set(true);
    }
    let _guard = guard::InApply;
    forward(job.payload, job.engine)
}

#[cfg(test)]
mod cases;
