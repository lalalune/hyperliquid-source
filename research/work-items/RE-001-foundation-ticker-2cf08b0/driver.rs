#![forbid(unsafe_code)]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[allow(dead_code)]
mod scheduled {
    include!("scheduled.rs");
    use futures_util::{Stream, stream::unfold};
    pin_project_lite::pin_project! {
        #[repr(transparent)]
        struct Boundary<F> {
            #[pin]
            inner: F,
        }
    }
    impl<F: Future> Future for Boundary<F> {
        type Output = F::Output;
        #[inline(never)]
        fn poll(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<F::Output> {
            self.project().inner.poll(cx)
        }
    }
    fn address<T: Stream>(_: &T) -> *const () {
        T::poll_next as *const ()
    }
    pub fn ticker(initial: Option<f64>, interval: f64, force: bool, key: u64) -> *const () {
        let stream = unfold(initial, move |delay| async move {
            let seconds = delay.unwrap_or(interval);
            if force {
                Boundary {
                    inner: timer_wait(seconds, tokio::time::sleep),
                }
                .await;
            } else {
                Boundary {
                    inner: wait(seconds, tokio::time::sleep),
                }
                .await;
            }
            let _metadata = (key, seconds);
            Some(((), None))
        });
        address(&stream)
    }
}
fn main() {
    std::hint::black_box(scheduled::ticker as *const ());
}
