use alloy_consensus::{transaction::RlpEcdsaDecodableTx, TxLegacy};
fn main() {
    std::hint::black_box(TxLegacy::rlp_decode_with_signature as *const ());
}
