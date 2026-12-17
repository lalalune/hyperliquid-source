//! Origin-prefixed #115 frames (writer 0x581f160). Use standard configuration.
//! Decode is an offline inverse for the selected writer branches. Its tag
//! consumption and budget are local policy, not a native receiver contract.
use crate::{
    Decode, DecodeError, DecoderImpl, Encode, EncodeError, EncoderImpl, Reader, Writer,
    de::{BlockHeaderWire, BlockSignature, QuorumWire, TimeoutWire},
};

#[derive(Debug, PartialEq, Eq)]
pub struct ForwardFrame {
    pub origin: [u8; 20],
    pub body: Body,
}

/// Vote rows retain wire order. No signature or consensus validation.
#[derive(Debug, PartialEq, Eq)]
pub enum Body {
    Opaque(Vec<u8>),
    Timeout(TimeoutWire),
    Header(BlockSignature, Box<BlockHeaderWire>),
    Vote(BlockSignature, [u8; 20], [u64; 5], [u8; 32]),
    TimeoutVote(BlockSignature, [u8; 20], [u64; 3], QuorumWire),
    Pair(BlockSignature, [u8; 20], [u8; 20], u32, u64),
}

impl Decode for ForwardFrame {
    fn decode<R: Reader>(d: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        let origin = Decode::decode(d)?;
        let body = match d.read_u8()? {
            0 => Body::Opaque(d.decode_byte_vec()?),
            1 => Body::Timeout(Decode::decode(d)?),
            2 => Body::Header(Decode::decode(d)?, Decode::decode(d)?),
            3 => Body::Vote(
                Decode::decode(d)?,
                Decode::decode(d)?,
                Decode::decode(d)?,
                Decode::decode(d)?,
            ),
            4 => Body::TimeoutVote(
                Decode::decode(d)?,
                Decode::decode(d)?,
                Decode::decode(d)?,
                Decode::decode(d)?,
            ),
            6 => Body::Pair(
                Decode::decode(d)?,
                Decode::decode(d)?,
                Decode::decode(d)?,
                d.read_u32()?,
                d.read_u64()?,
            ),
            _ => return Err(DecodeError::Other("unsupported forward frame tag")),
        };
        Ok(Self { origin, body })
    }
}

impl Encode for ForwardFrame {
    fn encode<W: Writer>(&self, e: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        e.write_bytes(&self.origin)?;
        match &self.body {
            Body::Opaque(bytes) => {
                e.write_u8(0)?;
                bytes.as_slice().encode(e)
            }
            Body::Timeout(t) => {
                e.write_u8(1)?;
                t.encode(e)
            }
            Body::Header(sig, h) => {
                e.write_u8(2)?;
                sig.encode(e)?;
                h.encode(e)
            }
            Body::Vote(sig, a, words, hash) => {
                e.write_u8(3)?;
                sig.encode(e)?;
                e.write_bytes(a)?;
                words.encode(e)?;
                e.write_bytes(hash)
            }
            Body::TimeoutVote(sig, a, words, q) => {
                e.write_u8(4)?;
                sig.encode(e)?;
                e.write_bytes(a)?;
                words.encode(e)?;
                q.encode(e)
            }
            Body::Pair(sig, a, b, x, y) => {
                e.write_u8(6)?;
                sig.encode(e)?;
                e.write_bytes(a)?;
                e.write_bytes(b)?;
                e.write_u32(*x)?;
                e.write_u64(*y)
            }
        }
    }
}
