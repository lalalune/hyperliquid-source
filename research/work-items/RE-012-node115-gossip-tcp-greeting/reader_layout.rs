use peer_reader::*;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BroadcastGroup {
    Default,
    SplitClientBlocks,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpId {
    Live,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpGreeting {
    pub send_abci: bool,
    pub broadcast_group: BroadcastGroup,
    pub id: TcpId,
}

impl Decode for BroadcastGroup {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        match u32::decode(decoder)? {
            0 => Ok(BroadcastGroup::Default),
            1 => Ok(BroadcastGroup::SplitClientBlocks),
            found => Err(DecodeError::UnexpectedVariant {
                type_name: "BroadcastGroup",
                allowed: &AllowedEnumVariants::Range { min: 0, max: 1 },
                found,
            }),
        }
    }
}
impl Decode for TcpId {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        match u32::decode(decoder)? {
            0 => Ok(TcpId::Live),
            found => Err(DecodeError::UnexpectedVariant {
                type_name: "TcpId",
                allowed: &AllowedEnumVariants::Range { min: 0, max: 0 },
                found,
            }),
        }
    }
}
impl Decode for TcpGreeting {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        Ok(Self {
            send_abci: bool::decode(decoder)?,
            broadcast_group: BroadcastGroup::decode(decoder)?,
            id: TcpId::decode(decoder)?,
        })
    }
}
#[no_mangle]
pub static DECODE: fn(
    &mut DecoderImpl<SliceReader<'static>, Configuration>,
) -> Result<TcpGreeting, DecodeError> = TcpGreeting::decode;
