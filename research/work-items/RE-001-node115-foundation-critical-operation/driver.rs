#![forbid(unsafe_code)]
use chrono::NaiveDateTime;
use parking_lot::Mutex;
use std::fmt::Arguments;
#[cfg(not(test))]
use std::hint::black_box;
/// The same record as node115_base::lock_id::CodeLocation.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct CodeLocation {
    pub fln: &'static str,
    pub line: u32,
}
#[repr(C)]
pub struct Data {
    name: String,
    rest: [u64; 48],
}
#[repr(C)]
pub struct State {
    init: fn() -> Data,
    prefix: [u64; 8],
    table: Mutex<Option<Data>>,
}
#[repr(C)]
pub struct Args<'a> {
    msg: &'a Arguments<'a>,
    other: &'a bool,
    first: &'a bool,
    second: &'a bool,
    site: &'a CodeLocation,
    time: &'a NaiveDateTime,
    state: &'a State,
}
type Output = Option<[String; 2]>;
#[inline(never)]
#[track_caller]
fn handle(
    data: &mut Data,
    msg: Arguments,
    first: bool,
    second: bool,
    site: CodeLocation,
    time: NaiveDateTime,
) -> Output {
    #[cfg(test)]
    {
        assert_ne!(site.line, u32::MAX);
        assert_eq!(msg.as_str(), Some("event"));
        data.rest[0] += 1;
        assert_eq!(time, NaiveDateTime::UNIX_EPOCH);
        return Some([first.to_string(), second.to_string()]);
    }
    #[cfg(not(test))]
    {
        black_box(std::panic::Location::caller());
        black_box((data, msg, first, second, site, time));
        assert!(black_box(true));
        black_box(None)
    }
}
#[inline(never)]
fn run(a: &Args) -> Option<Output> {
    let mut guard = a.state.table.lock();
    let data = guard.get_or_insert_with(a.state.init);
    let first = *a.first;
    let second = first || *a.second;
    Some(handle(data, *a.msg, first, second, *a.site, *a.time))
}
// Keep a second caller so the handler still receives the source location.
#[inline(never)]
pub fn retain(data: &mut Data, msg: Arguments, site: CodeLocation, time: NaiveDateTime) -> Output {
    handle(data, msg, false, false, site, time)
}

#[inline(never)]
pub fn invoke(a: &Args) -> Option<Output> {
    run(a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    fn init() -> Data {
        Data {
            name: String::new(),
            rest: [0; 48],
        }
    }
    fn attempt(state: &State, first: bool, second: bool, line: u32) -> Option<Output> {
        invoke(&Args {
            msg: &format_args!("event"),
            other: &false,
            first: &first,
            second: &second,
            site: &CodeLocation { fln: "test", line },
            time: &NaiveDateTime::UNIX_EPOCH,
            state,
        })
    }
    #[test]
    fn forwarding_and_reuse() {
        let state = State {
            init,
            prefix: [0; 8],
            table: Mutex::new(None),
        };
        for (a, b, y) in [
            (false, false, false),
            (false, true, true),
            (true, false, true),
            (true, true, true),
        ] {
            assert_eq!(
                attempt(&state, a, b, 3),
                Some(Some([a.to_string(), y.to_string()]))
            );
        }
        assert_eq!(state.table.try_lock().unwrap().as_ref().unwrap().rest[0], 4);
    }
    #[test]
    fn unlock_on_initializer_and_handler_unwind() {
        let mut state = State {
            init: || panic!("initialization"),
            prefix: [0; 8],
            table: Mutex::new(None),
        };
        assert!(catch_unwind(AssertUnwindSafe(|| attempt(&state, true, false, 2))).is_err());
        assert!(state.table.try_lock().unwrap().is_none());
        state.init = init;
        assert!(catch_unwind(AssertUnwindSafe(|| attempt(&state, true, false, u32::MAX))).is_err());
        assert!(state.table.try_lock().unwrap().is_some());
        assert!(attempt(&state, true, false, 2).is_some());
    }
}
