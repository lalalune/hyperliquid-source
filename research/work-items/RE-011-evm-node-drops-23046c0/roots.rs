//! RE-011 #3918. Retain the independently modelled node and wire drops. MIT.
use hlevm::{BlockBody, BlockBodyWire, EvmBlock};
use rethp::{Header, Signed, SignedAuthorization, TransactionSigned, TxEip1559Wire, TxEip2930Wire, TxEip4844Wire, TxEip7702};
use std::ptr::drop_in_place as drop;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

const _: () = {
    assert!(size_of::<EvmBlock>() == 0x378);
    assert!(std::mem::offset_of!(EvmBlock, body) == 0x330);
    assert!(size_of::<BlockBody>() == 72);
    assert!(size_of::<Header>() == 768);
    assert!(size_of::<rethp::Withdrawal>() == 48);
    assert!(size_of::<TransactionSigned>() == 336);
    assert!(size_of::<rethp::TransactionSignedWire>() == 304);
};

fn main() {
    std::hint::black_box([
        drop::<Signed<TxEip2930Wire>> as *const (),
        drop::<Signed<TxEip1559Wire>> as *const (),
        drop::<TxEip4844Wire> as *const (),
        drop::<TxEip7702<SignedAuthorization>> as *const (),
        drop::<EvmBlock> as *const (),
        drop::<BlockBody> as *const (),
        drop::<Vec<TransactionSigned>> as *const (),
        drop::<Vec<Header>> as *const (),
        drop::<TransactionSigned> as *const (),
        drop::<BlockBodyWire> as *const (),
    ]);
}
