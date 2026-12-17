//! Initial gossip-stream greeting. Separate from the ABCI stream response
//! enum. Node #115 decodes this prefix at 0x2ce1590..0x2ce172e.

use bincode_fork::{
    AllowedEnumVariants, Decode, DecodeError, DecoderImpl, Encode, EncodeError, EncoderImpl,
    Reader, Writer,
};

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

impl Encode for BroadcastGroup {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        encoder.write_u32(match self {
            Self::Default => 0,
            Self::SplitClientBlocks => 1,
        })
    }
}

impl Encode for TcpId {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        match self {
            Self::Live => encoder.write_u32(0),
        }
    }
}

impl Encode for TcpGreeting {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        self.send_abci.encode(encoder)?;
        self.broadcast_group.encode(encoder)?;
        self.id.encode(encoder)
    }
}

impl Decode for BroadcastGroup {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        // Matches node #115 0x2ce15ef: delegates to u32::decode so even a
        // single-byte varint claims four bytes from the bincode budget.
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
        // Matches node #115 0x2ce1662: second independent u32::decode call.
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
            send_abci: Decode::decode(decoder)?,
            broadcast_group: Decode::decode(decoder)?,
            id: Decode::decode(decoder)?,
        })
    }
}
