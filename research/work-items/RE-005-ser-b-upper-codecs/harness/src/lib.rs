//! Standard configuration monomorphization for static comparison only.
#![forbid(unsafe_code)]
pub mod error;
pub use error::EncodeError;
pub mod selector;

#[derive(Clone, Copy)]
pub struct Configuration {
    pub limit: Option<usize>,
}
pub trait Writer {
    fn write(&mut self, data: &[u8]) -> Result<(), EncodeError>;
}
pub struct SizeWriter(usize);
pub struct VecWriter(Vec<u8>);
impl Writer for SizeWriter {
    #[inline(always)]
    fn write(&mut self, data: &[u8]) -> Result<(), EncodeError> {
        self.0 += data.len();
        Ok(())
    }
}
impl Writer for VecWriter {
    #[inline(always)]
    fn write(&mut self, data: &[u8]) -> Result<(), EncodeError> {
        self.0.extend_from_slice(data);
        Ok(())
    }
}
pub struct EncoderImpl<W> {
    writer: W,
    pub config: Configuration,
}
impl<W: Writer> EncoderImpl<W> {
    #[inline]
    pub fn writer(&mut self) -> &mut W {
        &mut self.writer
    }
}
pub trait Encode {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError>;
}
impl Encode for u32 {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        let v = *self;
        let w = encoder.writer();
        if v < 251 {
            w.write(&[v as u8])
        } else if v <= u16::MAX as u32 {
            w.write(&[251])?;
            w.write(&(v as u16).to_le_bytes())
        } else {
            w.write(&[252])?;
            w.write(&v.to_le_bytes())
        }
    }
}
#[inline(never)]
pub fn encode_to_vec_ref<T: Encode>(
    value: &T,
    config: Configuration,
) -> Result<Vec<u8>, EncodeError> {
    let count = {
        let mut size = EncoderImpl {
            writer: SizeWriter(0),
            config,
        };
        value.encode(&mut size)?;
        size.writer.0
    };
    let mut enc = EncoderImpl {
        writer: VecWriter(Vec::with_capacity(count)),
        config,
    };
    value.encode(&mut enc)?;
    Ok(enc.writer.0)
}
