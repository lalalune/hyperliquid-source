//! Isolated tests. Only the temporary current directory receives output.
use base::records::{Liner, Writer};
use chrono::{NaiveDate, NaiveDateTime};
use node::diag::{buffer, payload, stats, write_at};
use node::rpc_prefix::Key;
use node::rpc_updates::{run, Report, Stores, Update};
use std::{
    cell::Cell,
    fs,
    future::Future,
    hint::black_box,
    io::Write,
    pin::pin,
    sync::Arc,
    task::{Context, Poll, Waker},
};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
pub fn opaque(_: *const u8) {
    panic!("unexpected sampler path");
}

fn at(nanos: u32) -> NaiveDateTime {
    NaiveDate::from_ymd_opt(2024, 2, 29)
        .unwrap()
        .and_hms_nano_opt(23, 59, 58, nanos)
        .unwrap()
}

fn expected(out: &mut Vec<u8>, time: &str, tx: usize, block: usize) {
    writeln!(out, "[\"{time}\",[\"Rpc store size stats\",[[\"tx_hash_to_tx\",{tx}],[\"block_hash_to_signed_block\",{block}]]]]").unwrap();
}

fn sink(name: &str) -> Liner {
    assert!(!std::path::Path::new(name).exists());
    Liner::new(name.to_owned())
}

#[test]
fn all_decimal_boundaries() {
    let mut counts = vec![usize::MAX];
    for power in 0..20 {
        let v = 10usize.pow(power);
        counts.extend([v - 1, v, v + 1]);
    }
    counts.sort_unstable();
    counts.dedup();
    assert_eq!(counts.len(), 61);
    let mut file = sink("width.jsonl");
    let mut stream = buffer(counts.len() * counts.len() * 128);
    for &n in &counts {
        for &m in &counts {
            let row: Report = (
                "Rpc store size stats",
                [("tx_hash_to_tx", n), ("block_hash_to_signed_block", m)],
            );
            write_at(&mut file, at(0), row);
            expected(&mut stream, "2024-02-29T23:59:58", n, m);
        }
    }
    drop(file);
    let actual = fs::read("width.jsonl").unwrap();
    assert_eq!(actual.len(), stream.len());
    assert_eq!(actual.iter().zip(&stream).position(|(x, y)| x != y), None);
    let rows = counts.len().pow(2);
    assert_eq!(actual.iter().filter(|&&b| b == b'\n').count(), rows);
    println!("{rows} rows, {} bytes", actual.len());
}

#[test]
fn title_escaping_unicode_and_reuse() {
    let mut file = sink("escaping.jsonl");
    let report: Report = ("a\"\\\t", [("x\n", 9), ("東\u{01}", 10)]);
    write_at(&mut file, at(123_456_789), report);
    write_at(&mut file, at(100_000_000), report);
    drop(file);
    let expected = concat!(
        r#"["2024-02-29T23:59:58.123456789",["a\"\\\t",[["x\n",9],["東\u0001",10]]]]"#,
        "\n",
        r#"["2024-02-29T23:59:58.100",["a\"\\\t",[["x\n",9],["東\u0001",10]]]]"#,
        "\n"
    );
    assert_eq!(fs::read_to_string("escaping.jsonl").unwrap(), expected);
}

#[derive(Default)]
struct Counts {
    tx: Cell<usize>,
    block: Cell<usize>,
}

impl Stores<(), ()> for &Counts {
    fn transaction_count(&self) -> usize {
        self.tx.get()
    }
    fn block_count(&self) -> usize {
        self.block.get()
    }
    fn store_transaction(&self, _: Key, _: Arc<()>) {
        self.tx.set(self.tx.get() + 1);
    }
    fn store_block(&self, _: Key, _: Box<()>) {
        self.block.set(self.block.get() + 1);
    }
}

#[test]
fn actual_worker_emits_before_applying() {
    let mut file = sink("worker.jsonl");
    let counts = Counts::default();
    let mut queue = [
        Update::Transaction([1; 32], Arc::new(())),
        Update::Block([2; 32], Box::new(())),
        Update::Block([3; 32], Box::new(())),
        Update::Transaction([4; 32], Arc::new(())),
    ]
    .into_iter();
    let mut due = [true, true, false, true].into_iter();
    {
        let mut worker = pin!(run(
            async || queue.next(),
            &counts,
            || due.next().unwrap(),
            |r| write_at(&mut file, at(123_000_000), r),
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(worker.as_mut().poll(&mut cx), Poll::Ready(()));
    }
    drop(file);
    assert_eq!((counts.tx.get(), counts.block.get()), (2, 2));
    let mut all = buffer(384);
    for (tx, blocks) in [(0, 0), (1, 0), (1, 2)] {
        expected(&mut all, "2024-02-29T23:59:58.123", tx, blocks);
    }
    assert_eq!(fs::read("worker.jsonl").unwrap(), all);
    // Keep the same cross-crate serialization users in the test link.
    node::diag::retain();
    black_box(node::abci_latency_sampler::Sampler::finish as *const ());
    black_box(node::abci_latency_sampler::others as *const ());
    black_box(node::abci_latency_sampler::more as *const ());
    black_box(node::abci_latency_sampler::swap as *const ());
}

#[test]
fn clocked_call_and_date_rollover() {
    let mut writer = Writer {
        prefix: "clock".to_owned(),
        rest: [0; 6],
        liner: Some(sink("previous.jsonl")),
        date: NaiveDate::MIN,
        last: at(0),
        hour: None,
        flushed: false,
    };
    let sample = stats(
        &mut writer,
        payload((
            "Rpc store size stats",
            [("tx_hash_to_tx", 7), ("block_hash_to_signed_block", 8)],
        )),
    );
    assert_eq!(writer.last, sample);
    assert_eq!(writer.date, sample.date());
    drop(writer);
    let mut all = buffer(128);
    expected(&mut all, &format!("{sample:?}"), 7, 8);
    assert_eq!(fs::read(format!("clock/{:?}", sample.date())).unwrap(), all);
    // The old Liner flushes on drop, which also lazily opens the old path.
    assert_eq!(fs::read("previous.jsonl").unwrap(), b"");
}
