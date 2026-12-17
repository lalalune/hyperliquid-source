#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
#[path = "../../base/src/lu.rs"]
mod lu;
#[path = "../../db/src/block_reader.rs"]
mod reader;
use reader::*;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Clone, Copy, Default)]
pub struct Extra(bool, [u8; 16]);
#[repr(C)]
pub struct Store {
    pad: [u64; 10],
    reader: Reader,
}
pub struct Row([u64; 124]);
impl Drop for Row {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box(&mut self.0);
        if std::hint::black_box(false) {
            panic!()
        }
    }
}
#[repr(align(16))]
pub enum RangeReadError {
    Payload([u8; 80]),
    StringPayload(String),
    E02,
    E03,
    E04,
    E05,
    E06,
    E07,
    E08,
    Gap,
    E10,
    E11,
    E12,
    E13,
    E14,
    E15,
    E16,
    E17,
    E18,
    E19,
    E20,
    E21,
    E22,
    E23,
    E24,
    E25,
    E26,
    E27,
    E28,
    E29,
    E30,
    E31,
    E32,
    E33,
    E34,
    E35,
    E36,
    E37,
    E38,
    Db(ReaderError),
}
impl From<ReaderError> for RangeReadError {
    fn from(e: ReaderError) -> Self {
        Self::Db(e)
    }
}
// Blank lines below preserve the observed async panic Location.





























































































































































































































































































































































































pub async fn complete(
    store: &Store,
    lo: u64,
    hi: u64,
    extra: Extra,
) -> Result<Vec<Row>, RangeReadError> {
    let Some(n) = hi.checked_sub(lo).and_then(|d| d.checked_add(1)) else {
        return Err(RangeReadError::Gap);
    };
    let rows = (Reader {
        bytes: Vec::from(&store.reader.bytes[..]),
        db: store.reader.db.clone(),
        flag: store.reader.flag,
    })
    .range_query_inclusive(lo, hi, extra)
    .await
    .map_err(RangeReadError::Db)?;
    if rows.len() as u64 != n {
        return Err(RangeReadError::Gap);
    }
    Ok(rows)
}
#[inline(never)]
fn drive(f: impl Future<Output = Result<Vec<Row>, RangeReadError>>) -> usize {
    let f = std::pin::pin!(f);
    match f.poll(&mut Context::from_waker(
        std::hint::black_box(Waker::noop()),
    )) {
        Poll::Ready(Ok(v)) => v.len(),
        _ => 0,
    }
}
#[inline(never)]
fn second(f: impl Future<Output = Result<Vec<Row>, RangeReadError>>) -> bool {
    let f = std::pin::pin!(f);
    f.poll(&mut Context::from_waker(
        std::hint::black_box(Waker::noop()),
    ))
    .is_pending()
}
// Two compile-time poll users. The harness has no database or runtime in main.
fn main() {
    if tokio::runtime::Handle::try_current().is_err() { return; }
    let s = Store {
        pad: [0; 10],
        reader: Reader {
            bytes: vec![0],
            db: Arc::new(0),
            flag: 1,
        },
    };
    std::hint::black_box(drive(complete(&s, 1, 3, Extra::default())));
    std::hint::black_box(second(complete(&s, 5, 8, Extra::default())));
}

#[test]
fn rejects_before_spawn() {
    let store = Store {
        pad: [0; 10],
        reader: Reader { bytes: Vec::new(), db: Arc::new(0), flag: 1 },
    };
    assert_eq!(std::mem::size_of::<Row>(), 0x3e0);
    for (lo, hi) in [(1, 0), (0, u64::MAX)] {
        let f = std::pin::pin!(complete(&store, lo, hi, Extra::default()));
        assert!(matches!(f.poll(&mut Context::from_waker(Waker::noop())),
                         Poll::Ready(Err(RangeReadError::Gap))));
    }
}

#[test]
fn inclusive_count_and_join_error() {
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let mut store = Store {
        pad: [0; 10],
        reader: Reader { bytes: vec![1], db: Arc::new(0), flag: 1 },
    };
    for (lo, hi, count) in [(u64::MAX, u64::MAX, 1), (2, 4, 3), (2, 4, 2), (2, 4, 4), (0, 0, 0)] {
        store.reader.flag = count;
        let result = rt.block_on(complete(&store, lo, hi, Extra::default()));
        match result {
            Ok(rows) => assert_eq!(rows.len() as u64, hi - lo + 1),
            Err(RangeReadError::Gap) => assert_ne!(u64::from(count), hi - lo + 1),
            _ => panic!("unexpected error"),
        }
        assert_eq!(Arc::strong_count(&store.reader.db), 1);
    }
    store.reader.flag = u8::MAX;
    let result = rt.block_on(complete(&store, 0, 0, Extra::default()));
    assert!(matches!(result, Err(RangeReadError::Db(ReaderError::Join(_)))));
}
