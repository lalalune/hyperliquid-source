//! MIT. Object-only rmp-serde collect_seq probe. The row serializer projects
//! scalar fields and variant keys to instantiate both writer types. It is
//! deliberately incomplete and unsuitable for encoding transactions.
use rethp::*;
use serde::{
    ser::{SerializeSeq, SerializeStruct},
    Serialize, Serializer,
};
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(transparent)]
pub struct Row(TransactionSignedWire);
struct Sig<'a>(&'a Signature);
impl Serialize for Sig<'_> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut state = s.serialize_struct("Signature", 3)?;
        state.serialize_field("r", &self.0.r)?;
        state.serialize_field("s", &self.0.s)?;
        state.serialize_field("yParity", &self.0.y_parity)?;
        state.end()
    }
}
struct Tx<'a>(&'a TransactionWire);
impl Serialize for Tx<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            TransactionWire::Legacy(v) => s.serialize_newtype_variant(
                "TransactionWire",
                0,
                "Legacy",
                &(v.chain_id, v.nonce, v.gas_price, v.gas_limit, v.value),
            ),
            TransactionWire::Eip2930(v) => s.serialize_newtype_variant(
                "TransactionWire",
                1,
                "Eip2930",
                &(v.chain_id, v.nonce, v.gas_price, v.gas_limit, v.value),
            ),
            TransactionWire::Eip1559(v) => s.serialize_newtype_variant(
                "TransactionWire",
                2,
                "Eip1559",
                &(
                    v.chain_id,
                    v.nonce,
                    v.gas_limit,
                    v.max_fee_per_gas,
                    v.max_priority_fee_per_gas,
                    v.value,
                ),
            ),
            TransactionWire::Eip4844(v) => s.serialize_newtype_variant(
                "TransactionWire",
                3,
                "Eip4844",
                &(
                    v.chain_id,
                    v.nonce,
                    v.gas_limit,
                    v.max_fee_per_gas,
                    v.max_priority_fee_per_gas,
                    v.value,
                ),
            ),
            TransactionWire::Eip7702(v) => s.serialize_newtype_variant(
                "TransactionWire",
                4,
                "Eip7702",
                &(
                    v.chain_id,
                    v.nonce,
                    v.gas_limit,
                    v.max_fee_per_gas,
                    v.max_priority_fee_per_gas,
                    v.value,
                ),
            ),
        }
    }
}
impl Serialize for Row {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut state = s.serialize_struct("TransactionSignedWire", 2)?;
        state.serialize_field("signature", &Sig(&self.0.signature))?;
        state.serialize_field("transaction", &Tx(&self.0.transaction))?;
        state.end()
    }
}
#[no_mangle]
pub fn write_seq(
    w: &mut rmp_serde::Serializer<&mut Vec<u8>>,
    rows: &Vec<Row>,
) -> Result<(), rmp_serde::encode::Error> {
    w.collect_seq(rows)
}
#[no_mangle]
pub fn write_end(
    w: &mut rmp_serde::Serializer<&mut Vec<u8>>,
    n: Option<usize>,
) -> Result<(), rmp_serde::encode::Error> {
    w.serialize_seq(n)?.end()
}
fn main() {
    std::hint::black_box(write_seq as *const ());
    std::hint::black_box(write_end as *const ());
}
