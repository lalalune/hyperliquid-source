use revm::database_interface::Database;
use revm::primitives::{Address, StorageKey, StorageValue, B256};
use revm::state::{AccountInfo, Bytecode};
pub struct ExtDb { pub n: u64 }
impl Database for ExtDb {
    type Error = std::convert::Infallible;
    fn basic(&mut self, a: Address) -> Result<Option<AccountInfo>, Self::Error> { self.n += a.0[0] as u64; Ok(None) }
    fn code_by_hash(&mut self, h: B256) -> Result<Bytecode, Self::Error> { self.n += h.0[0] as u64; Ok(Bytecode::default()) }
    fn storage(&mut self, a: Address, k: StorageKey) -> Result<StorageValue, Self::Error> { self.n += a.0[1] as u64; Ok(k) }
    fn block_hash(&mut self, n: u64) -> Result<B256, Self::Error> { self.n += n; Ok(B256::ZERO) }
}
