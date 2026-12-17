// Clean-room rebuild of node 115 evm-rpc jsonrpsee module glue (Refs 3922). MIT.
// build_17512c0 models node 115 0x17512c0, which registers eth_sendRawTransaction on a jsonrpsee 0.26.1
// RpcModule and converts it into Methods. The Methods drop it reaches (0x174ec20) is checked by ../verify.py.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use jsonrpsee_core::server::{Methods, RpcModule};
pub struct Ctx {
    pub inner: inner::Foo,
    pub flag: bool,
}
fn h(p: jsonrpsee_types::Params<'_>, c: &Ctx, _: &jsonrpsee_types::Extensions) -> Result<u64, jsonrpsee_types::ErrorObjectOwned> {
    let s: String = p.one()?;
    let _ = c.flag;
    Ok(s.len() as u64)
}
// Shape c: the context is bound before RpcModule::new, which keeps the 0x108-byte frame of the target.
#[no_mangle]
#[inline(never)]
pub fn build_17512c0(flag: bool) -> Methods {
    let ctx = Ctx { inner: inner::new(false), flag };
    let mut m = RpcModule::new(ctx);
    let _ = m.register_method("eth_sendRawTransaction", h);
    m.into()
}
fn main() {
    if std::hint::black_box(false) {
        std::hint::black_box(build_17512c0(std::hint::black_box(true)));
    }
}
