//! Sealed block model: a header with its cached hash, then the body. Layout from node #115.
use once_cell::sync::OnceCell;
use types::*;
#[repr(C)]
pub struct CachedHeader { pub header: Header, pub hash: OnceCell<B256> }
impl CachedHeader {
    #[inline]
    pub fn hash(&self) -> B256 { *self.hash.get_or_init(|| self.header.hash_slow()) }
}
pub struct Body { pub transactions: Vec<TransactionSigned>, pub ommers: Vec<Header>, pub withdrawals: Option<Vec<Withdrawal>> }
#[repr(C)]
pub struct Block { pub header: CachedHeader, pub body: Body }
pub struct Wire { pub hash: B256, pub header: Header, pub body: Body }
impl From<Wire> for Block {
    #[inline(never)]
    fn from(w: Wire) -> Block { Block { header: CachedHeader { header: w.header, hash: OnceCell::with_value(w.hash) }, body: w.body } }
}
