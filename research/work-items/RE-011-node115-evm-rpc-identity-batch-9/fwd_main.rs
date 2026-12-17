#![forbid(unsafe_code)]
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box;
use std::sync::Arc;
use sup::{builder_new, force_drop_arc, Forwarder};

pub struct Methods { pub a: usize, pub b: usize }
impl Drop for Methods {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut *self);
        if black_box(false) { panic!() }
    }
}
pub struct RpcModule<C> { pub ctx: Arc<C>, pub methods: Methods }
pub enum RegErr { A(String), B(String), C(String) }

#[inline(never)]
fn rpc_module_new<C>(f: C) -> RpcModule<C> {
    RpcModule { ctx: Arc::new(f), methods: Methods { a: black_box(1), b: black_box(2) } }
}
#[inline(never)]
fn rpc_register<C>(m: &mut RpcModule<C>, name: &'static str) -> Result<(), RegErr> {
    black_box((m, name));
    if black_box(false) { Err(RegErr::A(String::from("dup"))) } else { Ok(()) }
}
impl<C> From<RpcModule<C>> for Methods {
    #[inline]
    fn from(m: RpcModule<C>) -> Methods { m.methods }
}

#[inline(never)]
fn register_forwarder(chain: u8) -> Methods {
    let forwarder = Forwarder { builder: builder_new(false), chain };
    let mut module = rpc_module_new(forwarder);
    let _ = rpc_register(&mut module, "eth_sendRawTransaction");
    module.into()
}

fn main() {
    force_drop_arc(Arc::new(Forwarder { builder: builder_new(true), chain: 2 }));
    let mut m = rpc_module_new(Forwarder { builder: builder_new(true), chain: 2 });
    let _ = rpc_register(&mut m, black_box("other"));
    black_box(m);
    black_box(register_forwarder(black_box(1)));
}
