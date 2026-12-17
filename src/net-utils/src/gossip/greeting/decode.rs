use super::{
    AllowedEnumVariants, BroadcastGroup, Decode, DecodeError, DecoderImpl, Reader, TcpGreeting,
    TcpId,
};

// The two calls to 0x2cd79c0 each charge four bytes, even for one-byte tags.
impl Decode for BroadcastGroup {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        match u32::decode(decoder)? {
            0 => Ok(Self::Default),
            1 => Ok(Self::SplitClientBlocks),
            found => Err(DecodeError::UnexpectedVariant {
                type_name: "BroadcastGroup",
                allowed: &AllowedEnumVariants::Range { min: 0, max: 1 },
                found,
            }),
        }
    }
}

impl Decode for TcpId {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        match u32::decode(decoder)? {
            0 => Ok(Self::Live),
            found => Err(DecodeError::UnexpectedVariant {
                type_name: "TcpId",
                allowed: &AllowedEnumVariants::Range { min: 0, max: 0 },
                found,
            }),
        }
    }
}

impl Decode for TcpGreeting {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        Ok(Self {
            send_abci: bool::decode(decoder)?,
            broadcast_group: BroadcastGroup::decode(decoder)?,
            id: TcpId::decode(decoder)?,
        })
    }
}
