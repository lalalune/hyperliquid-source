include!("../delay-poll/loops.rs");

pub fn standalone(seconds: f64) -> Box<dyn Future<Output = ()>> {
    Box::new(wait(seconds))
}

#[test]
fn accept_retry_and_invalid_resumption() {
    use std::task::Waker;
    let mut cx = Context::from_waker(Waker::noop());
    for seconds in [1.0, 2.0] {
        let mut task = Box::into_pin(standalone(seconds));
        assert!(task.as_mut().poll(&mut cx).is_pending());
        assert!(task.as_mut().poll(&mut cx).is_ready());
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = task.as_mut().poll(&mut cx);
            }))
            .is_err()
        );
    }
}
