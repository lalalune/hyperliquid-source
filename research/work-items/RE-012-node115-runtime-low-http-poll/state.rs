//! Scalar control-flow projection of #115 0x2ae1360, not its Future ABI.
#[derive(Debug, PartialEq)]
enum Route { Initialize, Resume, CompletedPanic, UnwindPanic, Invalid }
fn route(state: u8) -> Route {
    match state { 0 => Route::Initialize, 1 => Route::CompletedPanic,
        2 => Route::UnwindPanic, 3 => Route::Resume, _ => Route::Invalid }
}
#[derive(Debug, PartialEq)]
enum Step { Pending, Ready, UnwrapPanic }
fn child_result(tag: u64, payload: u64) -> (Step, bool, Option<u8>) {
    if tag == 1 { (Step::Pending, false, Some(3)) }
    else if payload == 0 { (Step::Ready, true, Some(1)) }
    else { (Step::UnwrapPanic, true, None) }
}
// Cleanup runs before storing state 2; a cleanup panic does not reach that store.
fn unwind(capture_live: bool) -> (bool, u8) { (capture_live, 2) }
#[test]
fn dispatch() {
    assert_eq!((0..4).map(route).collect::<Vec<_>>(),
        vec![Route::Initialize, Route::CompletedPanic, Route::UnwindPanic, Route::Resume]);
    for value in 4..=255 { assert_eq!(route(value), Route::Invalid); }
}
#[test]
fn pending_payload_is_not_read() {
    for p in [0, 1, u64::MAX] { assert_eq!(child_result(1,p), (Step::Pending,false,Some(3))); }
}
#[test]
fn completion_drops_child_before_unwrap() {
    assert_eq!(child_result(0,0), (Step::Ready,true,Some(1)));
    for p in [1, u64::MAX] { assert_eq!(child_result(0,p), (Step::UnwrapPanic,true,None)); }
}
#[test]
fn unwind_retains_capture_cleanup_condition() {
    assert_eq!(unwind(false), (false,2)); assert_eq!(unwind(true), (true,2));
}
