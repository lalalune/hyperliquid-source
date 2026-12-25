//! Stand-ins for the rest of the original crate. They are not node code and are never matched.
//! Other users of the same tokio generics decide which codegen unit holds each tokio module.
use std::hint::black_box;

macro_rules! each {
    ($f:ident $($n:literal)*) => { black_box([$($f::<$n> as *const ()),*]) }
}

/// Gives tokio's channel list module a codegen unit of its own.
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
            31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60
            61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80);
    }
}

/// Moves tokio's runtime::context::budget out of the closure's codegen unit.
pub mod shots {
    use super::*;
    use tokio::sync::oneshot;

    #[inline(never)]
    pub fn wait<const N: usize>(rx: oneshot::Receiver<[u32; N]>) -> Option<[u32; N]> {
        rx.blocking_recv().ok()
    }

    pub fn keep() {
        each!(wait 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20);
    }
}
