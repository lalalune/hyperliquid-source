use evm_rpc::transaction::*;
use std::cell::RefCell;
use std::future::{poll_fn, Future};
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

#[derive(Default)]
struct Server(Rc<RefCell<Vec<&'static str>>>);
struct Store(Rc<RefCell<Vec<&'static str>>>);
impl Drop for Store {
    fn drop(&mut self) {
        self.0.borrow_mut().push("release");
    }
}
impl TransactionServer for Server {
    type AcquireError = u8;
    type Store = Store;
    fn acquire_store(&self, id: u64) -> Result<(Store, u8), u8> {
        self.0.borrow_mut().push("acquire");
        match id {
            0 => Err(7),
            1 => Ok((Store(self.0.clone()), 11)),
            _ => panic!("unexpected id"),
        }
    }
    fn handle(&self) -> u64 {
        self.0.borrow_mut().push("handle");
        23
    }
}
impl TransactionStore for Store {
    type Handle = u64;
    type Options = u8;
    type Response = Option<(u64, u64)>;
    type Error = u16;

    fn position(&self, hash: &[u8; 32]) -> Option<(u64, u64)> {
        self.0.borrow_mut().push("position");
        (*hash == [1; 32]).then_some((0, 42))
    }
    fn block_height(&self, hash: [u8; 32]) -> Option<u64> {
        self.0.borrow_mut().push("height");
        (hash == [2; 32]).then_some(u64::MAX)
    }
    fn missing() -> Self::Response {
        None
    }
    async fn by_number(
        &self,
        height: u64,
        index: u64,
        handle: u64,
        options: u8,
    ) -> Result<Self::Response, u16> {
        assert_eq!((handle, options), (23, 11));
        let mut first = true;
        poll_fn(|cx| {
            self.0.borrow_mut().push("poll");
            if std::mem::take(&mut first) {
                cx.waker().wake_by_ref();
                Poll::Pending
            } else if index == 0 {
                Poll::Ready(Err(99))
            } else {
                Poll::Ready(Ok(Some((height, index))))
            }
        })
        .await
    }
}

fn poll<F: Future>(f: Pin<&mut F>) -> Poll<F::Output> {
    f.poll(&mut Context::from_waker(Waker::noop()))
}

#[test]
fn acquisition_error_and_absent_keys_skip_inner_poll() {
    let s = Server::default();
    assert_eq!(
        poll(Box::pin(transaction_by_hash(&s, [1; 32], &0)).as_mut()),
        Poll::Ready(Err(7))
    );
    assert_eq!(s.0.take(), ["acquire"]);
    assert_eq!(
        poll(Box::pin(transaction_by_hash(&s, [0; 32], &1)).as_mut()),
        Poll::Ready(Ok(None))
    );
    assert_eq!(s.0.take(), ["acquire", "handle", "position", "release"]);
    assert_eq!(
        poll(Box::pin(transaction_by_block_hash(&s, [0; 32], 42, &1)).as_mut()),
        Poll::Ready(Ok(None))
    );
    assert_eq!(s.0.take(), ["acquire", "handle", "height", "release"]);
}

#[test]
fn resume_in_place_and_release_after_ready() {
    let s = Server::default();
    let mut tx = Box::pin(transaction_by_hash(&s, [1; 32], &1));
    assert_eq!(poll(tx.as_mut()), Poll::Pending);
    assert_eq!(s.0.take(), ["acquire", "handle", "position", "poll"]);
    assert_eq!(poll(tx.as_mut()), Poll::Ready(Ok(Some((0, 42)))));
    assert_eq!(s.0.take(), ["poll", "release"]);
    for (index, result) in [(0, Err(99)), (u64::MAX, Ok(Some((u64::MAX, u64::MAX))))] {
        let mut block = Box::pin(transaction_by_block_hash(&s, [2; 32], index, &1));
        assert_eq!(poll(block.as_mut()), Poll::Pending);
        assert_eq!(poll(block.as_mut()), Poll::Ready(result));
        assert_eq!(
            s.0.take(),
            ["acquire", "handle", "height", "poll", "poll", "release"]
        );
    }
}

#[test]
fn cancellation_releases_once_without_resolving_again() {
    let s = Server::default();
    let mut tx = Box::pin(transaction_by_block_hash(&s, [2; 32], 1, &1));
    assert_eq!(poll(tx.as_mut()), Poll::Pending);
    assert_eq!(s.0.take(), ["acquire", "handle", "height", "poll"]);
    drop(tx);
    assert_eq!(s.0.take(), ["release"]);
}
