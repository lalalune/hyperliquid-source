
/// One scope whose closure owns a bounded tokio sender (appended to the
/// lock-scopes driver by sources.py). The closure body stays out of line, so the
/// scope passes the 32-byte environment by pointer and drops the sender only on
/// unwind. The unbounded sender gives list::Tx<Item>::close a second caller,
/// which keeps it out of line and lets the bounded sender Tx::drop inline.
pub mod chans {
    use super::*;
    use std::hint::black_box;

    #[inline(never)]
    #[track_caller]
    pub fn drive2(id: &LockId, x: &[u64; 2], a: bool) {
        let tx = black_box(tokio::sync::mpsc::channel::<chanbase::Item>(1).0);
        drop(black_box(tokio::sync::mpsc::unbounded_channel::<chanbase::Item>().0));
        let env = (x, black_box([0u64; 2]), tx);
        black_box(scope(id, #[inline(never)] move || work(env), a));
    }
}
