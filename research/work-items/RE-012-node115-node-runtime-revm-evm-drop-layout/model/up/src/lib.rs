pub struct PadDb<const K: usize>(pub [u64; K], pub revm::database::EmptyDB);
impl<const K: usize> revm::Database for PadDb<K> {
    type Error = core::convert::Infallible;
    fn basic(&mut self, a: revm::primitives::Address) -> Result<Option<revm::state::AccountInfo>, Self::Error> { self.1.basic(a) }
    fn code_by_hash(&mut self, h: revm::primitives::B256) -> Result<revm::state::Bytecode, Self::Error> { self.1.code_by_hash(h) }
    fn storage(&mut self, a: revm::primitives::Address, i: revm::primitives::StorageKey) -> Result<revm::primitives::StorageValue, Self::Error> { self.1.storage(a, i) }
    fn block_hash(&mut self, n: u64) -> Result<revm::primitives::B256, Self::Error> { self.1.block_hash(n) }
}
#[inline(never)]
pub fn variant_pad<const K: usize>(arg: &str) {
    use revm::{ExecuteEvm, MainBuilder, MainContext};
    let ctx = revm::Context::mainnet().with_db(PadDb::<K>([arg.len() as u64; K], Default::default()));
    let mut evm = ctx.build_mainnet();
    let tx = revm::context::TxEnv::builder().gas_limit(1_000_000).data(revm::primitives::Bytes::copy_from_slice(arg.as_bytes())).build_fill();
    let _ = core::hint::black_box(evm.transact(tx));
}
