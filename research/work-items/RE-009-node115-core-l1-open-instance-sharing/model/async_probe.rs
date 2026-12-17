// Clean-room probe (MIT): does an async caller give DB::open::<&PathBuf> its own mono item?
// Built by probe.py with and without --cfg noasync; nothing here models node code byte for byte.
use rocksdb::{Options, DB};
use std::path::PathBuf;

#[inline(never)]
pub fn open_sync(o: &Options, p: &PathBuf) -> DB {
    DB::open(o, p).unwrap()
}

#[cfg(not(noasync))]
pub async fn open_async(o: Options, p: PathBuf) -> Option<DB> {
    std::future::ready(()).await;
    DB::open(&o, &p).ok()
}

#[cfg(not(noasync))]
#[inline(never)]
pub fn drive(o: Options, p: PathBuf) -> Option<DB> {
    let mut f = std::pin::pin!(open_async(o, p));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    loop {
        if let std::task::Poll::Ready(v) = std::future::Future::poll(f.as_mut(), &mut cx) {
            return v;
        }
    }
}
