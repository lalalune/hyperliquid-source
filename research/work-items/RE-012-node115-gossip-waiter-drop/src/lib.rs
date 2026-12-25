//! Probe for the receiver reference and copied four-byte context in the gossip poll.
#![forbid(unsafe_code)]
use std::hint::black_box;
use tokio::sync::broadcast::Receiver;
type Item = (usize, usize);

#[cfg(not(feature = "wider"))]
pub async fn wait(rx: &mut Receiver<Item>, context: u32) {
    let item = rx.recv().await;
    let _ = black_box((&*rx, context, item));
}
// Same extent with two input words consumed before suspension.
#[cfg(feature = "wider")]
pub async fn wait(rx: &mut Receiver<Item>, context: [u64; 2]) {
    black_box(context);
    let _ = rx.recv().await;
}

pub fn retain(rx: &mut Receiver<Item>) {
    fn keep<F: Future>(_: F) {
        black_box(std::ptr::drop_in_place::<F> as *const ());
        #[cfg(feature = "poll")]
        black_box(F::poll as *const ());
    }
    #[cfg(not(feature = "wider"))]
    keep(wait(rx, 0));
    #[cfg(feature = "wider")]
    keep(wait(rx, [0; 2]));
}

#[cfg(all(test, not(feature = "wider")))]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::task::{Context, Poll};
    use std::task::{Wake, Waker};

    struct Probe;
    impl Wake for Probe {
        fn wake(self: Arc<Self>) {}
    }

    #[test]
    fn unpolled_and_suspended_cleanup() {
        let (tx, mut rx) = tokio::sync::broadcast::channel(1);
        let owner = Arc::new(Probe);
        let waker = Waker::from(owner.clone());
        let mut cx = Context::from_waker(&waker);
        drop(wait(&mut rx, 0));
        assert_eq!(Arc::strong_count(&owner), 2);
        {
            let mut f = std::pin::pin!(wait(&mut rx, 1));
            assert_eq!(std::mem::size_of_val(&*f), 96);
            assert_eq!(f.as_mut().poll(&mut cx), Poll::Pending);
            assert_eq!(Arc::strong_count(&owner), 3);
        }
        assert_eq!(Arc::strong_count(&owner), 2);
        assert_eq!(tx.send((3, 5)).unwrap(), 1);
        assert_eq!(rx.try_recv(), Ok((3, 5)));
    }
}
