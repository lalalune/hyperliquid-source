//! Stand-ins for the rest of the original crate. They are not node code and are never matched.
use std::hint::black_box;

macro_rules! each {
    ($f:ident $($n:literal)*) => { black_box([$($f::<$n> as *const ()),*]) }
}

/// Gives tokio's channel list module a codegen unit of its own. The Vec and Arc drops then share a
/// unit, so the link-time optimizer can see that dropping an Arc<Vec<u8>> never unwinds.
pub mod queues {
    use super::*;
    use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};

    #[inline(never)]
    pub fn pass<const N: usize>(
        tx: &UnboundedSender<[u32; N]>,
        rx: &mut UnboundedReceiver<[u32; N]>,
        item: [u32; N],
    ) -> Option<[u32; N]> {
        let _ = tx.send(item);
        rx.try_recv().ok()
    }

    #[rustfmt::skip]
    pub fn keep() {
        each!(pass 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30
            31 32 33 34 35 36 37 38 39 40);
    }
}
