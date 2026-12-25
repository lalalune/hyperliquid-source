#![forbid(unsafe_code)]
#[path = "../../../src/node115-db/archive-block/tests/support/admission.rs"]
mod fixture;

pub use node115_archive_block::{checked, reader, stored};
#[path = "../../../src/node115-db/archive-block/async_reader.rs"]
mod async_reader;
use async_reader::{
    RangeResult, ReaderError, background, block, range_query_inclusive, read_complete_range,
};
use node115_archive_block::{EvmBlockWire, checked::CheckedArchiveRow, reader::BlockReader};
use node115_db::rocks_db::RocksDbShard;
use node115_rocksdb_checkpoint::OwnedHome;
use std::{
    future::Future,
    hint::black_box,
    net::IpAddr,
    pin::{Pin, pin},
    sync::mpsc,
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::task::spawn_blocking;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn number(row: CheckedArchiveRow) -> u64 {
    let EvmBlockWire::Reth115(block) = row.block;
    block.header().number
}

#[inline(never)]
fn drive<F: Future>(f: Pin<&mut F>, cx: &mut Context<'_>) -> Poll<F::Output> {
    f.poll(cx)
}

async fn run<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    std::future::poll_fn(|cx| drive(f.as_mut(), cx)).await
}

#[inline(never)]
fn synthetic_error(n: u64) -> anyhow::Error {
    anyhow::anyhow!("task {n} was cancelled")
}
#[inline(never)]
fn named_error(id: &str, text: &str) -> anyhow::Error {
    anyhow::anyhow!("{id}: {text}")
}
fn check_messages() {
    assert_eq!(named_error("a", "b").to_string(), "a: b");
    assert_eq!(synthetic_error(65).to_string(), "task 65 was cancelled");
    let cases = [
        (
            ReaderError::InvalidHeight(u64::MAX),
            "invalid block height: 18446744073709551615",
        ),
        (
            ReaderError::DailyLimit(32),
            "More than 32 archived blocks queried in one day",
        ),
        (
            ReaderError::Join(anyhow::anyhow!("stopped").context("cancelled")),
            "Tokio spawn_blocking join: cancelled\n\nCaused by:\n    stopped",
        ),
        (
            ReaderError::RocksDb("synthetic".into()),
            "rocks db error: synthetic",
        ),
        (
            ReaderError::from(stored::StoredDecodeError::Message("fixture".into())),
            "could not deserialize db value: fixture",
        ),
    ];
    for (error, text) in black_box(cases) {
        assert_eq!(error.to_string(), text);
    }
}

async fn check_tasks(reader: BlockReader) {
    // A tagged 17-byte stand-in, no sockets or peer information.
    let a = IpAddr::from([0; 4]);
    let b = IpAddr::from([0; 16]);
    assert_eq!(size_of::<IpAddr>(), 17);
    let (started, ready) = mpsc::sync_channel(1);
    let (release, wait) = mpsc::sync_channel(1);
    let gate = spawn_blocking(move || {
        started.send(()).unwrap();
        wait.recv_timeout(Duration::from_secs(60)).unwrap()
    });
    ready.recv_timeout(Duration::from_secs(60)).unwrap();
    let cancelled = spawn_blocking(|| 42);
    let id = cancelled.id();
    cancelled.abort();
    let mut point = pin!(block(reader.clone(), 255, black_box(a)));
    let mut range = pin!(range_query_inclusive(
        reader.clone(),
        255,
        257,
        black_box(b)
    ));
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..2 {
        assert!(drive(point.as_mut(), &mut cx).is_pending());
        assert!(drive(range.as_mut(), &mut cx).is_pending());
    }
    // The rejecting branches finish before even attempting to queue a task.
    for (low, high) in [(1, 0), (u64::MAX, 0), (0, u64::MAX)] {
        let mut check = pin!(read_complete_range(&reader, low, high, a));
        assert!(matches!(
            check.as_mut().poll(&mut cx),
            Poll::Ready(RangeResult::Rejected)
        ));
    }
    release.send(()).unwrap();
    gate.await.unwrap();
    let join = cancelled.await.unwrap_err();
    assert!(join.is_cancelled());
    let error = ReaderError::Join(async_reader::join_error(
        &"evm_archive_block BlockReader::block",
        join,
    ));
    assert_eq!(
        error.to_string(),
        format!(
            "Tokio spawn_blocking join: evm_archive_block BlockReader::block: task {id} was cancelled"
        )
    );
    assert_eq!(number(point.await.unwrap()), 5);
    assert_eq!(
        range
            .await
            .unwrap()
            .into_iter()
            .map(number)
            .collect::<Vec<_>>(),
        [5, 6]
    );
    assert_eq!(
        number(run(block(reader.clone(), black_box(255), b)).await.unwrap()),
        5
    );
    for h in [254, 257, 258] {
        assert!(
            matches!(block(reader.clone(),black_box(h),a).await, Err(ReaderError::InvalidHeight(n)) if n==h)
        );
    }
    for (start, end, expected) in [(255, 256, vec![5, 6]), (u64::MAX, u64::MAX, vec![7])] {
        match read_complete_range(&reader, start, end, b).await {
            RangeResult::Complete(rows) => {
                assert_eq!(rows.into_iter().map(number).collect::<Vec<_>>(), expected)
            }
            RangeResult::Failed(e) => panic!("{e}"),
            RangeResult::Rejected => panic!("rejected complete range"),
        }
    }
    for (start, end) in [(254, 255), (255, 257), (257, 257), (258, 258)] {
        assert!(matches!(
            read_complete_range(&reader, start, end, a).await,
            RangeResult::Rejected
        ));
    }
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(|info| {
        if info.payload_as_str() != Some("synthetic panic") {
            eprintln!("{info}");
        }
    }));
    let failure = background(
        || panic!("synthetic panic"),
        "evm_archive_block BlockReader::range_query_inclusive",
    )
    .await;
    std::panic::set_hook(previous);
    let error = ReaderError::Join(failure.unwrap_err()).to_string();
    assert!(
        error.starts_with(
            "Tokio spawn_blocking join: evm_archive_block BlockReader::range_query_inclusive: task "
        ),
        "{error}"
    );
    assert!(
        error.ends_with(" panicked with message \"synthetic panic\""),
        "{error}"
    );
}
fn main() {
    check_messages();
    let home = std::env::args().nth(1).unwrap();
    assert!(!std::path::Path::new(&home).exists());
    let hub = OwnedHome::<false>::new(home).into_hub(Some(0));
    let db = &hub.dbs[&RocksDbShard::Rpc];
    let reader = BlockReader::new(&hub).unwrap();
    let kind = reader.kind();
    let key = |h: u64| kind.prefixed_key(&h.to_be_bytes());
    for (height, number) in [(255, 5), (256, 6), (u64::MAX, 7)] {
        db.put(key(height), fixture::empty_archive(number)).unwrap();
    }
    db.put(key(257), vec![0xc1]).unwrap();
    tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .build()
        .unwrap()
        .block_on(check_tasks(reader));
    println!(
        "PASS native point and range pending twice, ready, context change, missing and corrupt heights, count and overflow guards, max height, cancellation, panic, five error messages"
    );
}
