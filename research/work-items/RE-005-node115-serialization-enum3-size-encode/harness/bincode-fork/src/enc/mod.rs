use crate::*;

pub mod write;
pub use write::*;

pub struct EncoderImpl<W: Writer, C> {
    pub writer: W,
    pub config: C,
}

pub trait EncConfig { const VARIABLE: bool; const ENDIAN: Endian; }
impl EncConfig for Configuration { const VARIABLE: bool = true; const ENDIAN: Endian = Endian::Little; }

pub trait Encoder {
    type W: Writer;
    type C: EncConfig;
    fn writer(&mut self) -> &mut Self::W;
}

impl<W: Writer, C: EncConfig> Encoder for EncoderImpl<W, C> {
    type W = W;
    type C = C;
    #[inline]
    fn writer(&mut self) -> &mut Self::W { &mut self.writer }
}

pub trait Encode {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError>;
}

#[inline]
pub fn varint_encode_u32<W: Writer>(writer: &mut W, endian: Endian, val: u32) -> Result<(), EncodeError> {
    if val <= SINGLE_BYTE_MAX as _ {
        writer.write(&[val as u8])
    } else if val <= u16::MAX as _ {
        writer.write(&[U16_BYTE])?;
        match endian {
            Endian::Big => writer.write(&(val as u16).to_be_bytes()),
            Endian::Little => writer.write(&(val as u16).to_le_bytes()),
        }
    } else {
        writer.write(&[U32_BYTE])?;
        match endian {
            Endian::Big => writer.write(&val.to_be_bytes()),
            Endian::Little => writer.write(&val.to_le_bytes()),
        }
    }
}

#[inline(never)]
pub fn varint_encode_u64<W: Writer>(writer: &mut W, endian: Endian, val: u64) -> Result<(), EncodeError> {
    if val <= SINGLE_BYTE_MAX as _ {
        writer.write(&[val as u8])
    } else if val <= u16::MAX as _ {
        writer.write(&[U16_BYTE])?;
        match endian {
            Endian::Big => writer.write(&(val as u16).to_be_bytes()),
            Endian::Little => writer.write(&(val as u16).to_le_bytes()),
        }
    } else if val <= u32::MAX as _ {
        writer.write(&[U32_BYTE])?;
        match endian {
            Endian::Big => writer.write(&(val as u32).to_be_bytes()),
            Endian::Little => writer.write(&(val as u32).to_le_bytes()),
        }
    } else {
        writer.write(&[U64_BYTE])?;
        match endian {
            Endian::Big => writer.write(&val.to_be_bytes()),
            Endian::Little => writer.write(&val.to_le_bytes()),
        }
    }
}

#[inline(never)]
pub fn varint_encode_usize<W: Writer>(writer: &mut W, endian: Endian, val: usize) -> Result<(), EncodeError> {
    varint_encode_u64(writer, endian, val as u64)
}

impl Encode for u32 {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        if E::C::VARIABLE {
            varint_encode_u32(encoder.writer(), E::C::ENDIAN, *self)
        } else {
            match E::C::ENDIAN {
                Endian::Big => encoder.writer().write(&self.to_be_bytes()),
                Endian::Little => encoder.writer().write(&self.to_le_bytes()),
            }
        }
    }
}

impl Encode for u64 {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        if E::C::VARIABLE {
            varint_encode_u64(encoder.writer(), E::C::ENDIAN, *self)
        } else {
            match E::C::ENDIAN {
                Endian::Big => encoder.writer().write(&self.to_be_bytes()),
                Endian::Little => encoder.writer().write(&self.to_le_bytes()),
            }
        }
    }
}

impl<T: Encode, const N: usize> Encode for [T; N] {
    #[inline(never)]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        for item in self.iter() {
            item.encode(encoder)?;
        }
        Ok(())
    }
}

#[inline(never)]
pub fn encode_u8_array<const N: usize, E: Encoder>(arr: &[u8; N], encoder: &mut E) -> Result<(), EncodeError> {
    encoder.writer().write(arr)
}
