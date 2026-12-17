#![forbid(unsafe_code)]
//! Force the callback specializations and keep the method name arguments dynamic.
#![allow(dead_code)]
use std::{hint::black_box, sync::Arc};
use support::{Callback, Error, Server, Table};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod method_router;
mod registration;
use registration::*;
impl Registry for Table {
    type Server = Server;
    fn initialize(server: Server) -> Module<Self> {
        init(server)
    }
    type Error = Error;
    type Callback = Callback;
    #[inline(always)]
    fn callback<const I: usize, const ASYNC: bool>(server: Arc<Server>) -> Callback {
        if !ASYNC {
            return Callback::Sync(Arc::new(move || {
                black_box((I, &server));
            }));
        }
        if I == 1 || I == 3 {
            Callback::Async(Arc::new(callback(server, start::<I, 2>)))
        } else {
            Callback::Async(Arc::new(callback(server, start::<I, 3>)))
        }
    }
    #[inline(always)]
    fn insert(&mut self, name: &'static str, cb: Callback) -> Result<(), Error> {
        support::insert(self, name, cb)
    }
}
#[inline(never)]
fn init(server: Server) -> Module<Table> {
    Module {
        server: Arc::new(server),
        table: Table(black_box([0; 2])),
    }
}
fn main() {
    black_box(build::<Table> as fn(Server) -> _);
    black_box(init as fn(Server) -> _);
    black_box(Module::<Table>::register::<0, false> as fn(&mut Module<Table>, &'static str) -> _);
    black_box(Module::<Table>::register::<1, true> as fn(&mut Module<Table>, &'static str) -> _);
    black_box(Module::<Table>::register::<2, false> as fn(&mut Module<Table>, &'static str) -> _);
    black_box(Module::<Table>::register::<3, true> as fn(&mut Module<Table>, &'static str) -> _);
    black_box(Module::<Table>::register::<4, true> as fn(&mut Module<Table>, &'static str) -> _);
    black_box(Module::<Table>::register::<5, false> as fn(&mut Module<Table>, &'static str) -> _);
    black_box(Module::<Table>::register::<6, false> as fn(&mut Module<Table>, &'static str) -> _);
    black_box(Module::<Table>::register::<7, true> as fn(&mut Module<Table>, &'static str) -> _);
    black_box(Module::<Table>::register::<8, true> as fn(&mut Module<Table>, &'static str) -> _);
    black_box(Module::<Table>::register::<9, true> as fn(&mut Module<Table>, &'static str) -> _);
    black_box(Module::<Table>::register::<10, true> as fn(&mut Module<Table>, &'static str) -> _);
    black_box(Module::<Table>::register::<11, true> as fn(&mut Module<Table>, &'static str) -> _);
    black_box(Module::<Table>::register::<12, false> as fn(&mut Module<Table>, &'static str) -> _);
    black_box(Module::<Table>::register::<13, true> as fn(&mut Module<Table>, &'static str) -> _);
    black_box(Module::<Table>::register::<14, false> as fn(&mut Module<Table>, &'static str) -> _);
    black_box(Module::<Table>::register::<15, true> as fn(&mut Module<Table>, &'static str) -> _);
    black_box(Module::<Table>::register::<16, true> as fn(&mut Module<Table>, &'static str) -> _);
    black_box(Module::<Table>::register::<17, true> as fn(&mut Module<Table>, &'static str) -> _);
    black_box(Module::<Table>::register::<18, false> as fn(&mut Module<Table>, &'static str) -> _);
    black_box(Module::<Table>::register::<19, true> as fn(&mut Module<Table>, &'static str) -> _);
    black_box(Module::<Table>::register::<20, false> as fn(&mut Module<Table>, &'static str) -> _);
    black_box(Module::<Table>::register::<21, false> as fn(&mut Module<Table>, &'static str) -> _);
    black_box(Module::<Table>::register::<22, false> as fn(&mut Module<Table>, &'static str) -> _);
    black_box(Module::<Table>::register::<23, true> as fn(&mut Module<Table>, &'static str) -> _);
    black_box(Module::<Table>::register::<24, true> as fn(&mut Module<Table>, &'static str) -> _);
    black_box(Module::<Table>::register::<25, false> as fn(&mut Module<Table>, &'static str) -> _);
}
use support::{Extensions, Id, Params};
struct Pending<const I: usize, const N: usize>(Params, Arc<Server>, Extensions, [u64; N]);
impl<const I: usize, const N: usize> Drop for Pending<I, N> {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!()
        }
        black_box(self);
    }
}
impl<const I: usize, const N: usize> std::future::Future for Pending<I, N> {
    type Output = usize;
    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<usize> {
        black_box((self, cx));
        black_box(std::task::Poll::Ready(I))
    }
}
fn start<const I: usize, const N: usize>(
    p: Params,
    s: Arc<Server>,
    e: Extensions,
    id: Id,
    limit: usize,
) -> impl std::future::Future<Output = usize> {
    async move {
        let v = Pending::<I, N>(p, s, e.clone(), [0; N]).await;
        black_box((v, id, limit)).0
    }
}
