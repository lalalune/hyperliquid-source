#![forbid(unsafe_code)]
use tokio::task::{JoinError, spawn_blocking};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
#[cold]
fn diagnostic(args: std::fmt::Arguments<'_>) -> anyhow::Error {
    match args.as_str() {
        Some(s) => anyhow::Error::msg(s),
        None => anyhow::Error::msg(std::fmt::format(args)),
    }
}
#[inline(never)]
fn join_error(label: &&str, error: JoinError) -> anyhow::Error {
    diagnostic(format_args!("{}: {error}", *label))
}

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
    mpsc,
};
use std::time::Duration;

struct Tracked(Arc<AtomicUsize>);
impl Drop for Tracked {
    fn drop(&mut self) {
        assert_eq!(self.0.fetch_add(1, Ordering::SeqCst), 0);
    }
}

fn check(label: &str, err: JoinError, message: Option<&str>) {
    assert_eq!(err.is_cancelled(), message.is_none());
    let suffix = match message {
        None => format!("task {} was cancelled", err.id()),
        Some("") => format!("task {} panicked", err.id()),
        Some(s) => format!("task {} panicked with message {s:?}", err.id()),
    };
    let got = join_error(&label, err);
    assert_eq!(
        got.downcast_ref::<String>(),
        Some(&format!("{label}: {suffix}"))
    );
}

fn main() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    let point = "evm_archive_block BlockReader::block";
    let range = "evm_archive_block BlockReader::range_query_inclusive";
    assert_eq!(
        diagnostic(format_args!("archive")).downcast_ref::<&str>(),
        Some(&"archive")
    );
    rt.block_on(async {
        let (ready, wait) = mpsc::channel();
        let (resume, gate) = mpsc::channel();
        let first = spawn_blocking(move || {
            ready.send(()).unwrap();
            gate.recv_timeout(Duration::from_secs(10)).unwrap();
        });
        wait.recv_timeout(Duration::from_secs(10)).unwrap();
        let queued = spawn_blocking(|| 0);
        queued.abort();
        resume.send(()).unwrap();
        first.await.unwrap();
        check(point, queued.await.unwrap_err(), None);
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let borrowed = spawn_blocking(|| panic!("read failed")).await.unwrap_err();
        let owned = spawn_blocking(|| std::panic::panic_any(String::from("range failed")))
            .await
            .unwrap_err();
        let count = Arc::new(AtomicUsize::new(0));
        let token = Tracked(count.clone());
        let opaque = spawn_blocking(move || std::panic::panic_any(token))
            .await
            .unwrap_err();
        std::panic::set_hook(hook);
        check(point, borrowed, Some("read failed"));
        check(range, owned, Some("range failed"));
        assert_eq!(count.load(Ordering::SeqCst), 0);
        check(range, opaque, Some(""));
        assert_eq!(count.load(Ordering::SeqCst), 1);
    });
    println!("Queued cancellation, borrowed and owned messages, opaque payload released once");
}
