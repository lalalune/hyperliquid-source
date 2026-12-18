// MIT. Eleven synchronous jsonrpsee methods: nine on one context, one each on two others.
use ctxlib::{Ctx, Ctx2, Ctx3};
use jsonrpsee_core::server::RpcModule;
use jsonrpsee_types::{ErrorObjectOwned, Params};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

macro_rules! methods {
    ($m:ident; $($name:literal => $k:literal),*) => {
        $(let _ = $m.register_method($name, |p: Params, c: &Ctx, _| -> Result<u64, ErrorObjectOwned> {
            Ok(c.v.len() as u64 * $k + p.as_str().map_or(0, |s| s.len()) as u64)
        });)*
    };
}

fn build(c: Ctx) -> RpcModule<Ctx> {
    let mut m = RpcModule::new(c);
    methods!(m; "m1" => 1, "m2" => 2, "m3" => 3, "m4" => 4, "m5" => 5, "m6" => 6, "m7" => 7, "m8" => 8, "m9" => 9);
    m
}

fn other() -> (RpcModule<Ctx2>, RpcModule<Ctx3>) {
    let mut a = RpcModule::new(Ctx2(Box::new(1u8), vec![]));
    let _ = a.register_method("n1", |p: Params, c: &Ctx2, _| -> Result<u64, ErrorObjectOwned> { Ok(c.1.len() as u64 + p.as_str().map_or(0, |s| s.len()) as u64) });
    let mut b = RpcModule::new(Ctx3(Box::new(1u8), vec![]));
    let _ = b.register_method("n2", |p: Params, c: &Ctx3, _| -> Result<u64, ErrorObjectOwned> { Ok(c.1.len() as u64 * 3 + p.as_str().map_or(0, |s| s.len()) as u64) });
    (a, b)
}

fn main() {
    let m = build(Ctx { v: std::hint::black_box(vec![1, 2]), w: Default::default(), d: Box::new(1u8) });
    std::hint::black_box(m);
    let c = std::sync::Arc::new(Ctx { v: vec![], w: Default::default(), d: Box::new(2u8) });
    std::hint::black_box(ctxlib::hold(c));
    std::hint::black_box(other());
    std::hint::black_box(ctxlib::hold2(std::sync::Arc::new(Ctx2(Box::new(3u8), vec![])), std::sync::Arc::new(Ctx3(Box::new(4u8), vec![]))));
}
