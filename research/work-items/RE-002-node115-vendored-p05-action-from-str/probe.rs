
// Two async callers of serde_json::from_str::<Action>, appended to the RE-005 upper-mode main.rs by build.sh.
// The MIR inliner does not inline into coroutine bodies, so from_str stays a separate generic instance.
use std::future::Future;
async fn parse_one(b: String) -> usize {
    match serde_json::from_str::<Action>(&b) {
        Ok(a) => { black_box(a); 3 }
        Err(e) => { black_box(e); 0 }
    }
}
async fn parse_two(b: String) -> usize {
    match serde_json::from_str::<Action>(&b) {
        Ok(a) => { black_box(a); 7 }
        Err(e) => { black_box(e); 1 }
    }
}
fn run<F: Future>(f: F) -> bool {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    std::pin::pin!(f).poll(&mut cx).is_ready()
}
