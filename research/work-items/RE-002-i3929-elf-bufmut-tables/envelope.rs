use alloy_consensus::{
    transaction::RlpEcdsaEncodableTx, EthereumTxEnvelope, TxEip1559, TxEip2930, TxEip4844, TxEip7702,
};
use alloy_eips::eip2718::Encodable2718;
type Envelope = EthereumTxEnvelope<TxEip4844>;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn retain<T: RlpEcdsaEncodableTx>() {
    std::hint::black_box(T::tx_hash_with_type as *const ());
    #[cfg(extra)]
    std::hint::black_box(T::rlp_encode_signed as *const ());
}

fn main() {
    retain::<TxEip2930>();
    retain::<TxEip1559>();
    retain::<TxEip7702>();
    retain::<TxEip4844>();
    std::hint::black_box(Envelope::encode_2718 as *const ());
    std::hint::black_box(std::mem::size_of::<Envelope>());
}
