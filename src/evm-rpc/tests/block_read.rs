use evm_rpc::block_read::{read_by_number, BlockReader, BlockSelector::*, BlockStore};
use std::cell::RefCell;
use std::future::{poll_fn, Future};
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

#[derive(Clone, Default)]
struct Reader(Rc<RefCell<Vec<(u64, u8)>>>);

impl BlockReader for Reader {
    type Block = u64;
    type Options = u8;
    type Failure = u8;

    async fn read_block(self, height: u64, options: u8) -> Result<u64, u8> {
        self.0.borrow_mut().push((height, options));
        let mut first = true;
        poll_fn(|cx| {
            if std::mem::take(&mut first) {
                cx.waker().wake_by_ref();
                Poll::Pending
            } else if options == 0xff {
                Poll::Ready(Err(options))
            } else {
                Poll::Ready(Ok(height))
            }
        })
        .await
    }
}

#[derive(Debug, PartialEq)]
enum StoreError {
    Read(u8),
}

impl From<u8> for StoreError {
    fn from(error: u8) -> Self {
        Self::Read(error)
    }
}

impl BlockStore for Reader {
    type Reader = Reader;
    type Error = StoreError;

    fn reader(&self) -> &Reader {
        self
    }
}

#[test]
fn selector_jump_table_and_resume() {
    let mut cx = Context::from_waker(Waker::noop());
    for (selector, height) in [
        (Latest, 37),
        (Finalized, 37),
        (Safe, 37),
        (Earliest, 0),
        (Number(0), 0),
        (Number(u64::MAX), u64::MAX),
    ] {
        let store = Reader::default();
        let mut lookup = Box::pin(read_by_number(&store, selector, 37, 5));
        assert!(lookup.as_mut().poll(&mut cx).is_pending());
        assert_eq!(Rc::strong_count(&store.0), 2);
        assert_eq!(lookup.as_mut().poll(&mut cx), Poll::Ready(Ok(Some(height))));
        assert_eq!(*store.0.borrow(), [(height, 5)]);
        assert_eq!(Rc::strong_count(&store.0), 1);
    }
}

#[test]
fn pending_selector_bypasses_read_and_failure_preserves_payload() {
    let store = Reader::default();
    let mut cx = Context::from_waker(Waker::noop());
    let mut bypass = Box::pin(read_by_number(&store, Pending, 0, 0xff));
    assert_eq!(bypass.as_mut().poll(&mut cx), Poll::Ready(Ok(None)));
    assert!(store.0.borrow().is_empty());

    let mut lookup = Box::pin(read_by_number(&store, Latest, 0, 0xff));
    assert!(lookup.as_mut().poll(&mut cx).is_pending());
    assert_eq!(
        lookup.as_mut().poll(&mut cx),
        Poll::Ready(Err(StoreError::Read(0xff)))
    );
    assert_eq!(*store.0.borrow(), [(0, 0xff)]);
    assert_eq!(Rc::strong_count(&store.0), 1);
}

#[test]
fn cancel_drops_reader() {
    let store = Reader::default();
    let mut lookup = Box::pin(read_by_number(&store, Earliest, 1, 3));
    assert!(lookup
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
        .is_pending());
    assert_eq!(Rc::strong_count(&store.0), 2);
    drop(lookup);
    assert_eq!(Rc::strong_count(&store.0), 1);
}
