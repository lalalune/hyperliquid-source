// SPDX-License-Identifier: MIT
// Offline controls for the independently authored, code-bound check_lines body.
#[path = "../RE-009-node115-abci-line-count-watch/probe/base.rs"]
mod base;
use std::{cell::RefCell, panic::Location};
#[derive(Default)]
struct State { mode: u8, calls: Vec<String> }
thread_local! { static STATE: RefCell<State> = RefCell::new(State::default()); }
#[unsafe(no_mangle)]
fn opaque_name() -> String { String::new() }
#[unsafe(no_mangle)]
fn opaque_count(path: &str, _: &Location<'_>) -> anyhow::Result<u64> {
    STATE.with(|s| {
        let mut s=s.borrow_mut(); s.calls.push(format!("count:{path}"));
        match s.mode { 1 => Err(anyhow::anyhow!("fixture")), 2 => panic!("count fixture"),
                       3 => Ok(u64::MAX), _ => Ok(0) }
    })
}
#[unsafe(no_mangle)]
fn opaque_read(path: &str, _: &Location<'_>) -> anyhow::Result<String> {
    STATE.with(|s| {
        let mut s=s.borrow_mut(); s.calls.push(format!("read:{path}"));
        match s.mode { 4 => Err(anyhow::anyhow!("fixture")), 5 => panic!("read fixture"),
                       _ => Ok(" \t fixture \r\n".into()) }
    })
}
fn run(mode:u8,path:&str)->(bool,Vec<String>) {
    STATE.with(|s| *s.borrow_mut()=State{mode,calls:vec![]});
    let ok=std::panic::catch_unwind(||base::check_lines(path)).is_ok();
    (ok, STATE.with(|s|s.borrow().calls.clone()))
}
#[test] fn failed_count_stops_before_tolerance() {
    assert_eq!(run(1,"x"),(true,vec!["count:x".into()]));
}
#[test] fn empty_and_unicode_paths_zero_and_max_counts() {
    for mode in [0,3] { for p in ["","α/β","a\0b"] {
        assert_eq!(run(mode,p),(true,vec![format!("count:{p}"),format!("read:{p}.tolerance")]));
    }}
}
#[test] fn tolerance_error_is_discarded() {
    assert_eq!(run(4,"x"),(true,vec!["count:x".into(),"read:x.tolerance".into()]));
}
#[test] fn callback_panics_unwind_to_caller() {
    assert_eq!(run(2,"x"),(false,vec!["count:x".into()]));
    assert_eq!(run(5,"x"),(false,vec!["count:x".into(),"read:x.tolerance".into()]));
    assert!(run(0,"after").0);
}
