//! The greeting of a gossip stream. Decoders as in src/net-utils/src/gossip/greeting/decode.rs; the two enums have a module of
//! their own, and the error of the first field is returned with a `match` instead of `?`.
mod enums {
    use bincode_fork::{AllowedEnumVariants, DecodeError};
    use codec::{Decode, Reader};
    type DecoderImpl<R> = codec::DecoderImpl<R, codec::Configuration>;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum BroadcastGroup {
        Default,
        SplitClientBlocks,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TcpId {
        Live,
    }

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
}

use bincode_fork::DecodeError;
use codec::{Configuration, Decode, DecoderImpl, Reader};
pub use enums::{BroadcastGroup, TcpId};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpGreeting {
    pub send_abci: bool,
    pub broadcast_group: BroadcastGroup,
    pub id: TcpId,
}

impl Decode for TcpGreeting {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        let send_abci = match bool::decode(decoder) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        Ok(Self { send_abci, broadcast_group: BroadcastGroup::decode(decoder)?, id: TcpId::decode(decoder)? })
    }
}

/// A stand-in that follows the greeting decoder in its object, as some function does in #115. Without it the unwind record of the greeting
/// decoder is the last of the object and gets four bytes of padding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NeighbourOfTheGreeting(pub bool);

impl Decode for NeighbourOfTheGreeting {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        Ok(Self(bool::decode(decoder)?))
    }
}
