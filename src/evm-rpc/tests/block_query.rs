use evm_rpc::{
    block_query::{self as query, BlockCore, StoredBlock, SystemTransactions},
    block_read::{BlockReader, BlockSelector::*, BlockStore},
};
use std::future::{poll_fn, Future};
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

#[derive(Clone, Default)]
struct Reader(Rc<()>);
struct Block(u64, Vec<u8>);
impl BlockReader for Reader {
    type Block = Block;
    type Options = u8;
    type Failure = u8;
    async fn read_block(self, n: u64, o: u8) -> Result<Block, u8> {
        let mut first = true;
        poll_fn(|cx| {
            if std::mem::take(&mut first) {
                cx.waker().wake_by_ref();
                Poll::Pending
            } else if o == 255 {
                Poll::Ready(Err(o))
            } else {
                Poll::Ready(Ok(Block(n, vec![o])))
            }
        })
        .await
    }
}
impl BlockStore for Reader {
    type Reader = Self;
    type Error = u16;
    fn reader(&self) -> &Self {
        self
    }
}
impl StoredBlock for Block {
    type Core = Core;
    type Receipts = Vec<u8>;
    fn into_core(self) -> Core {
        Core(self.0)
    }
    fn into_parts(self) -> (Core, Vec<u8>) {
        (Core(self.0), self.1)
    }
}
struct Core(u64);
impl BlockCore for Core {
    type Error = u32;
    type Transaction = (u64, u64);
    type FullBlock = (u64, bool);
    fn transaction(self, i: u64) -> Result<Option<Self::Transaction>, u32> {
        Ok((i != 0).then_some((self.0, i)))
    }
    fn block(self, full: bool) -> Result<Self::FullBlock, u32> {
        Ok((self.0, full))
    }
    fn transaction_count(&self) -> u64 {
        self.0
    }
}
struct Client(u8);
impl SystemTransactions<Block> for Client {
    type Output = (u64, Vec<u8>, u8);
    type Error = u32;
    fn system_transactions(&self, h: Core, r: Vec<u8>) -> Self::Output {
        (h.0, r, self.0)
    }
}
fn finish<F: Future>(f: F) -> F::Output {
    let mut f = Box::pin(f);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(f.as_mut().poll(&mut cx).is_pending());
    let Poll::Ready(value) = f.as_mut().poll(&mut cx) else {
        panic!()
    };
    value
}
#[test]
fn ready_keeps_the_projection_inputs_across_suspension() {
    let r = Reader::default();
    assert_eq!(
        finish(query::transaction(&r, Latest, u64::MAX, 42, 1)),
        Ok(Some((42, u64::MAX)))
    );
    assert_eq!(finish(query::transaction(&r, Latest, 0, 42, 1)), Ok(None));
    assert_eq!(
        finish(query::count(&r, Number(u64::MAX), 0, 1)),
        Ok(Some([u64::MAX, 0, 0, 0]))
    );
    assert_eq!(
        finish(query::block(&r, Earliest, 33, true, 0)),
        Ok(Some((0, true)))
    );
    assert_eq!(
        finish(query::system(&r, Safe, &Client(4), 33, 2)),
        Ok(Some((33, vec![2], 4)))
    );
}
#[test]
fn missing_block_bypasses_conversions_and_errors_propagate() {
    let r = Reader::default();
    let mut cx = Context::from_waker(Waker::noop());
    assert_eq!(
        Box::pin(query::system(&r, Pending, &Client(3), 2, 255))
            .as_mut()
            .poll(&mut cx),
        Poll::Ready(Ok(None))
    );
    assert_eq!(finish(query::block(&r, Latest, 3, false, 255)), Err(255));
    assert_eq!(finish(query::transaction(&r, Latest, 0, 3, 255)), Err(255));
    assert_eq!(
        finish(query::system(&r, Latest, &Client(2), 3, 255)),
        Err(255)
    );
    assert_eq!(finish(query::count(&r, Latest, 3, 255)), Err(255));
}
#[test]
fn canceled_after_first_poll_releases_each_read() {
    let r = Reader::default();
    fn cancel(f: impl Future, r: &Reader) {
        let mut f = Box::pin(f);
        assert!(f
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
        assert_eq!(Rc::strong_count(&r.0), 2);
        drop(f);
        assert_eq!(Rc::strong_count(&r.0), 1);
    }
    cancel(query::transaction(&r, Latest, 1, 2, 0), &r);
    cancel(query::block(&r, Latest, 1, false, 0), &r);
    cancel(query::count(&r, Latest, 1, 0), &r);
    cancel(query::system(&r, Latest, &Client(3), 1, 0), &r);
}
