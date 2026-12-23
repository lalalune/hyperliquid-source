#![allow(dead_code)]
use alloy_consensus::{BlockBody, EthereumTxEnvelope, Header, TxEip4844};
use once_cell::sync::OnceCell;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub type Envelope = EthereumTxEnvelope<TxEip4844>;

pub struct Sealed {
    header: Header,
    hash: OnceCell<[u8; 32]>,
}
pub struct Block {
    sealed: Sealed,
    body: BlockBody<Envelope>,
}

const _: () = {
    assert!(size_of::<Block>() == 888);
    assert!(align_of::<Block>() == 8);
    assert!(size_of::<Envelope>() == 336);
    assert!(align_of::<Envelope>() == 16);
    assert!(std::mem::offset_of!(Block, body) == 0x330);
    assert!(std::mem::offset_of!(Sealed, hash) == 0x300);
};

pub trait Owned {}
macro_rules! erase {
    ($name:ident, $ty:ty) => {
        impl Owned for $ty {}
        #[unsafe(no_mangle)]
        pub fn $name(v: &$ty) -> &dyn Owned {
            v
        }
    };
}
erase!(block, Block);

mod signed {
    use super::*;
    use alloy_consensus::TxEip7702;
    #[cfg(outlined)]
    use alloy_consensus::{Signed, TxEip1559, TxEip2930};

    #[cfg(outlined)]
    erase!(limited, Vec<Signed<TxEip2930>>);
    #[cfg(outlined)]
    erase!(base, Vec<Signed<TxEip1559>>);
    erase!(blob, Vec<TxEip4844>);
    erase!(auth, Vec<TxEip7702>);
}
