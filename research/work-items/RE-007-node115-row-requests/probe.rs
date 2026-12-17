//! Instantiates the row requests for both observed owner layouts.
//! The owners' answers stand in for unknown checks. No target code executes.
#![forbid(unsafe_code)]

#[path = "../../../src/clearinghouse/src/asset_mark.rs"]
mod asset_mark;
#[path = "../../../src/clearinghouse/src/oracle_notional.rs"]
mod oracle_notional;
#[path = "../../../src/clearinghouse/src/row_requests.rs"]
mod row_requests;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod owners {
    use crate::row_requests::{Address, Clearinghouses, Kind, Order, Origin, Reply, Scope};
    use std::{hint::black_box, panic::Location};

    type Answer = fn(&[u64], &Address, &Kind, &Scope, &'static Location<'static>) -> Reply;

    pub(crate) struct Owner<const N: usize> {
        pub answer: Answer,
        pub words: [u64; N],
    }

    impl<const N: usize> Clearinghouses for Owner<N> {
        #[track_caller]
        #[inline(never)]
        fn refusal(&mut self, user: &Address, scope: Scope, kind: &Kind) -> Option<Reply> {
            let reply = (self.answer)(&self.words, user, kind, &scope, Location::caller());
            reply.is_err().then_some(reply)
        }

        #[inline(never)]
        fn request(&mut self, asset: &u64, order: Order, user: &Address, origin: Origin) -> Reply {
            black_box((asset, &order.words, &order.rest, &origin));
            let scope = Scope::Other(*asset);
            (self.answer)(&self.words, user, &order.kind, &scope, Location::caller())
        }
    }
}

mod first {
    use crate::{owners::Owner, row_requests::*};

    #[inline(never)]
    pub(crate) fn rows(owner: &mut Owner<248>, rows: Vec<Row>) -> Vec<Outcome> {
        request_rows(owner, rows)
    }
}

#[cfg(both)]
mod second {
    use crate::{owners::Owner, row_requests::*};

    #[inline(never)]
    pub(crate) fn rows(owner: &mut Owner<614>, rows: Vec<Row>) -> Vec<Outcome> {
        request_rows(owner, rows)
    }
}

#[inline(never)]
pub fn retain() {
    std::hint::black_box(first::rows as fn(_, _) -> _);
    #[cfg(both)]
    std::hint::black_box(second::rows as fn(_, _) -> _);
}
