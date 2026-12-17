#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Clean-room MIT candidate for node #115 FDE 0x2a0bf50 (evm_store.rs:488).
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use tikv_jemallocator::Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;
#[derive(Clone, Copy)]
pub enum BlockTag {
    Latest,
    Finalized,
    Safe,
    Earliest,
    Pending,
    Number(u64),
}
#[derive(Clone, Copy, Default)]
pub struct Extra17(pub bool, pub [u8; 16]);
pub struct Db {
    pub x: u64,
}
#[repr(C)]
pub struct Store {
    pub pad: [u64; 10],
    pub bytes: Vec<u8>,
    pub handle: Handle,
}
#[derive(Clone)]
pub struct Handle {
    pub db: Arc<Db>,
    pub flag: u8,
}
pub enum Block {
    A([u64; 123]),
    B([u64; 123]),
}
#[inline(never)]
fn mk_block(v: u64) -> Result<Block, E32> {
    #[cfg(test)]
    if v == u64::MAX {
        return Err(E32 {
            a: v,
            b: 42,
            c: 11,
            d: 8,
        });
    }
    std::hint::black_box(Ok(Block::A([v; 123])))
}
#[repr(C)]
pub struct E32 {
    pub a: u64,
    pub b: u8,
    pub c: u64,
    pub d: u8,
}
macro_rules! def_store_err96 {
    ($($v:ident),*) => {
        #[repr(align(16))]
        pub enum StoreErr { Payload([u8; 80]), StringPayload(String), $($v,)* E39(E32) }
    };
}
def_store_err96!(
    E02, E03, E04, E05, E06, E07, E08, E09, E10, E11, E12, E13, E14, E15, E16, E17, E18, E19, E20,
    E21, E22, E23, E24, E25, E26, E27, E28, E29, E30, E31, E32x, E33, E34, E35, E36, E37, E38
);
pub struct Leaf {
    pub buf: [u64; 10],
}
impl Drop for Leaf {
    #[inline(never)]
    fn drop(&mut self) {
        if std::hint::black_box(false) {
            panic!("leaf drop");
        }
        std::hint::black_box(&mut self.buf);
    }
}
impl Future for Leaf {
    type Output = Result<Block, E32>;
    #[inline(never)]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let b = std::hint::black_box(&self.buf);
        if b[0] == 7 {
            std::hint::black_box(cx.waker());
            return Poll::Pending;
        }
        Poll::Ready(std::hint::black_box(mk_block(b[1])))
    }
}
#[inline(never)]
fn make_leaf(bytes: &[u8], h: &Handle, n: u64, extra: Extra17) -> Leaf {
    std::hint::black_box((bytes, h, n, extra));
    Leaf {
        buf: std::hint::black_box([n; 10]),
    }
}
pub async fn fetch_block(bytes: Vec<u8>, h: Handle, n: u64, extra: Extra17) -> Result<Block, E32> {
    let r = make_leaf(&bytes, &h, n, extra).await;
    std::hint::black_box(&bytes);
    r
}
pub async fn caller_a(store: &Store, tag: BlockTag) -> usize {
    match get_block_at(store, tag, 1, Extra17::default()).await {
        Ok(Some(_)) => 1,
        Ok(None) => 2,
        Err(_) => 3,
    }
}
pub async fn caller_b(store: &Store, tag: BlockTag) -> usize {
    match get_block_at(store, tag, 2, Extra17(true, [3; 16])).await {
        Ok(Some(Block::B(_))) => 1,
        Ok(_) => 2,
        Err(_) => 4,
    }
}
pub async fn caller_c(store: &Store, tag: BlockTag) -> usize {
    match get_block_at(store, tag, 3, Extra17::default()).await {
        Ok(Some(Block::A(..))) => 9,
        Ok(_) => 2,
        Err(_) => 5,
    }
}
pub async fn other_fetch(store: &Store) -> usize {
    match fetch_block(
        store.bytes.clone(),
        store.handle.clone(),
        4,
        Extra17::default(),
    )
    .await
    {
        Ok(_) => 1,
        Err(_) => 7,
    }
}
fn drive<F: Future<Output = usize>>(f: F) -> usize {
    let mut f = std::pin::pin!(f);
    let mut cx = Context::from_waker(std::hint::black_box(Waker::noop()));
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => 0,
    }
}
fn main() {
    let store = Store {
        pad: [0; 10],
        bytes: vec![1, 2, 3],
        handle: Handle {
            db: Arc::new(Db { x: 1 }),
            flag: 1,
        },
    };
    let tag = std::hint::black_box(BlockTag::Number(5));
    let r = drive(caller_a(&store, tag))
        + drive(caller_b(&store, tag))
        + drive(caller_c(&store, tag))
        + drive(other_fetch(&store));
    std::hint::black_box(r);
}

impl From<E32> for StoreErr {
    fn from(e: E32) -> Self {
        Self::E39(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn store() -> Store {
        Store {
            pad: [0; 10],
            bytes: vec![1],
            handle: Handle {
                db: Arc::new(Db { x: 0 }),
                flag: 1,
            },
        }
    }
    #[test]
    fn layout() {
        use std::mem::{offset_of, size_of, size_of_val};
        let s = store();
        assert_eq!(offset_of!(Store, bytes), 0x50);
        assert_eq!(offset_of!(Store, handle), 0x68);
        assert_eq!(size_of::<Block>(), 992);
        assert_eq!(size_of::<StoreErr>(), 96);
        assert_eq!(size_of::<E32>(), 32);
        assert_eq!(
            size_of_val(&get_block_at(&s, BlockTag::Latest, 0, Extra17::default())),
            248
        );
    }

    #[test]
    fn selector_and_completion() {
        use BlockTag::*;
        let s = store();
        let mut cx = Context::from_waker(Waker::noop());
        for (tag, expected) in [
            (Latest, 9),
            (Finalized, 9),
            (Safe, 9),
            (Number(13), 13),
            (Earliest, 0),
        ] {
            let f = std::pin::pin!(get_block_at(&s, tag, 9, Extra17::default()));
            let Poll::Ready(Ok(Some(Block::A(words)))) = f.poll(&mut cx) else {
                panic!()
            };
            assert_eq!(words[0], expected);
        }
        let absent = std::pin::pin!(get_block_at(&s, Pending, 7, Extra17::default()));
        assert!(matches!(absent.poll(&mut cx), Poll::Ready(Ok(None))));
        let err = std::pin::pin!(get_block_at(&s, Number(u64::MAX), 0, Extra17::default()));
        assert!(matches!(
            err.poll(&mut cx),
            Poll::Ready(Err(StoreErr::E39(E32 {
                a: u64::MAX,
                b: 42,
                c: 11,
                d: 8
            })))
        ));
    }

    #[test]
    fn suspended_fetch_retains_handle_until_cancelled() {
        let s = store();
        {
            let mut cx = Context::from_waker(Waker::noop());
            let mut f = std::pin::pin!(get_block_at(&s, BlockTag::Latest, 7, Extra17::default()));
            for _ in 0..2 {
                assert!(f.as_mut().poll(&mut cx).is_pending());
                assert_eq!(Arc::strong_count(&s.handle.db), 2);
            }
        }
        assert_eq!(Arc::strong_count(&s.handle.db), 1);
    }
}

// Keep the opening brace at the async panic Location, line 488 column 42.
#[rustfmt::skip]











































































































































































































































pub async fn get_block_at(
    store: &Store,
    tag: BlockTag,
    latest: u64,
    extra: Extra17,
) -> Result<Option<Block>, StoreErr>     {
    let n = match tag {
        BlockTag::Latest | BlockTag::Finalized | BlockTag::Safe => latest,
        BlockTag::Earliest => 0,
        BlockTag::Pending => return Ok(None),
        BlockTag::Number(n) => n,
    };
    let result = fetch_block(
        store.bytes.clone(),
        Handle {
            db: store.handle.db.clone(),
            flag: store.handle.flag,
        },
        n,
        extra,
    )
    .await;
    // Stage the fetched result as an optional value before converting the error.
    let output: Result<Option<Block>, StoreErr> = {
        let mut fetched = None;
        fetched.replace(result);
        Ok(fetched.transpose()?)
    };
    output
}
