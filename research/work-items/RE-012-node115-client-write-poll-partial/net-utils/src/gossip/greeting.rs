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

mod decode;

#[cfg(test)]
mod tests {
    use super::*;
    use bincode_fork::{SliceReader, standard};

    #[test]
    fn tag_errors_stop_at_the_offending_field() {
        for (wire, name, max, found, charge, consumed) in [
            (&[0, 2, 0][..], "BroadcastGroup", 1, 2, 5, 2),
            (&[1, 1, 251, 1, 0, 99][..], "TcpId", 0, 1, 9, 5),
            (
                &[1, 252, 1, 2, 3, 4, 0][..],
                "BroadcastGroup",
                1,
                0x04030201,
                5,
                6,
            ),
        ] {
            let mut reader =
                DecoderImpl::new(SliceReader::new(wire), standard().with_limit_bytes(9));
            let Err(DecodeError::UnexpectedVariant {
                type_name,
                allowed,
                found: actual,
            }) = TcpGreeting::decode(&mut reader)
            else {
                panic!("expected invalid {name}");
            };
            assert_eq!((type_name, actual), (name, found));
            assert_eq!(*allowed, AllowedEnumVariants::Range { min: 0, max });
            assert_eq!(reader.bytes_read(), charge);
            assert_eq!(reader.reader().remaining(), &wire[consumed..]);
        }
    }
}
