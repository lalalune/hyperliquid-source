#[derive(serde::Deserialize)]
pub enum EvmBlockWire<B> {
    Reth115(B),
}

#[derive(serde::Deserialize)]
pub struct SealedBlockWire {
    pub header: SealedHeaderWire,
    pub body: BlockBodyWire,
}

#[derive(serde::Deserialize)]
pub struct SealedHeaderWire {
    pub hash: alloy_primitives::B256,
    pub header: alloy_consensus::Header,
}

#[derive(serde::Deserialize)]
pub struct BlockBodyWire {
    pub transactions: Vec<node115_archive_block::wire::TransactionSignedWire>,
    pub ommers: Vec<alloy_consensus::Header>,
    pub withdrawals: Option<alloy_eips::eip4895::Withdrawals>,
}

#[inline(never)]
pub fn retain_elements() {
    use std::{hint::black_box, ptr::drop_in_place};
    black_box(drop_in_place::<node115_archive_block::wire::ReceiptWire> as *const ());
    black_box(drop_in_place::<node115_archive_block::transaction::TransactionWire> as *const ());
}
