use std::sync::Arc;
use bincode_fork::*;
use block::consensus::client_block::BlockWire;
type Attachment = Option<Arc<Vec<([u8; 32], Arc<Vec<u8>>)>>>;
pub enum ClientBlockWireOrTx {
    Block(ClientBlockWire),
    Tx(Arc<Vec<u8>>),
}
impl Decode for ClientBlockWireOrTx {
    #[inline(never)]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        match u32::decode(d)? {
            0 => Ok(Self::Block(Decode::decode(d)?)),
            1 => Ok(Self::Tx(Decode::decode(d)?)),
            found => Err(DecodeError::UnexpectedVariant {
                type_name: "ClientBlockWireOrTx",
                allowed: &AllowedEnumVariants::Range { min: 0, max: 1 },
                found,
            }),
        }
    }
}
#[inline(never)]
fn main() {
    type Input = DecoderImpl<SliceReader<'static>, Configuration>;
    std::hint::black_box(<Arc<Vec<u8>>>::decode::<Input> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Vec<BlockWire>> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Option<BlockWire>> as *const ());
    std::hint::black_box(ClientBlockWireOrTx::decode::<Input> as *const ());
    std::hint::black_box(Attachment::decode::<Input> as *const ());
}
pub struct ClientBlockWire(pub Arc<BlockWire>, pub Attachment);
impl Decode for ClientBlockWire {
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Self(Decode::decode(d)?, Decode::decode(d)?))
    }
}
