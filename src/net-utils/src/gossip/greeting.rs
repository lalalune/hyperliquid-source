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

impl Encode for TcpGreeting {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        self.send_abci.encode(encoder)?;
        encoder.write_u32(match self.broadcast_group {
            BroadcastGroup::Default => 0,
            BroadcastGroup::SplitClientBlocks => 1,
        })?;
        match self.id {
            TcpId::Live => encoder.write_u32(0),
        }
    }
}

impl Decode for TcpGreeting {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        let send_abci = bool::decode(decoder)?;
        // Both tags go through the same u32 reader. Even a single-byte
        // encoding claims four bytes from the bincode allocation budget.
        let broadcast_group = match decoder.read_u32()? {
            0 => BroadcastGroup::Default,
            1 => BroadcastGroup::SplitClientBlocks,
            found => {
                return Err(DecodeError::UnexpectedVariant {
                    type_name: "BroadcastGroup",
                    allowed: &AllowedEnumVariants::Range { min: 0, max: 1 },
                    found,
                });
            }
        };
        let id = match decoder.read_u32()? {
            0 => TcpId::Live,
            found => {
                return Err(DecodeError::UnexpectedVariant {
                    type_name: "TcpId",
                    allowed: &AllowedEnumVariants::Range { min: 0, max: 0 },
                    found,
                });
            }
        };
        Ok(Self {
            send_abci,
            broadcast_group,
            id,
        })
    }
}
