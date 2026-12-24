//! Two-pass encoding of a value: size it, allocate, write it. Stand-in for `encode_sized` of src/bincode-fork/src/enc.rs
//! as it was when RE-012-node115-greeting-write matched 0x232b860 and 0x58238a0. The body of the two passes stays
//! external, because only the signatures matter here. Compiled and compared, never run.
use std::sync::Arc;

/// Eight kinds, so `Ok` has the tag 8 that #115 tests after each pass.
pub enum EncodeError {
    UnexpectedEnd,
    SizeOverflow,
    AllocationFailed,
    Io { inner: std::io::Error, index: usize },
    Other(&'static str),
    OtherString(String),
    InvalidSystemTime { duration: std::time::Duration },
    Serde(String),
}

/// Two words, passed in two registers at 0x232b86d. Only the first kind is seen.
#[derive(Clone, Copy)]
#[repr(u64)]
pub enum EncoderConfig {
    Varint,
    VarintLimited(u64),
}

pub struct EncoderImpl<W> {
    pub writer: W,
    pub config: EncoderConfig,
}

pub struct SizeWriter {
    pub bytes_written: u64,
}

pub struct VecWriter {
    pub inner: Vec<u8>,
}

pub trait Writer: Sized {
    fn pass(value: &Greeting, encoder: &mut EncoderImpl<Self>) -> Result<(), EncodeError>;
}

pub struct Greeting(pub [u64; 32]);

unsafe extern "Rust" {
    fn greeting_body(value: &Greeting, encoder: *mut (), sizing: bool) -> Result<(), EncodeError>;
}

/// In #115 both passes are functions of the program, so they are called directly.
#[inline(never)]
fn size_greeting(value: &Greeting, encoder: &mut EncoderImpl<SizeWriter>) -> Result<(), EncodeError> {
    unsafe { greeting_body(value, (&raw mut *encoder).cast(), true) }
}

#[inline(never)]
fn write_greeting(value: &Greeting, encoder: &mut EncoderImpl<VecWriter>) -> Result<(), EncodeError> {
    unsafe { greeting_body(value, (&raw mut *encoder).cast(), false) }
}

impl Writer for SizeWriter {
    fn pass(value: &Greeting, encoder: &mut EncoderImpl<Self>) -> Result<(), EncodeError> {
        size_greeting(value, encoder)
    }
}

impl Writer for VecWriter {
    fn pass(value: &Greeting, encoder: &mut EncoderImpl<Self>) -> Result<(), EncodeError> {
        write_greeting(value, encoder)
    }
}

pub trait Encode {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError>;
}

impl Encode for Greeting {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        W::pass(self, encoder)
    }
}

impl<T: Encode + ?Sized> Encode for Arc<T> {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        (**self).encode(encoder)
    }
}

#[inline(never)]
pub fn encode_sized<E: Encode>(value: &E, config: EncoderConfig) -> Result<Vec<u8>, EncodeError> {
    let size = {
        let mut measure = EncoderImpl { writer: SizeWriter { bytes_written: 0 }, config };
        value.encode(&mut measure)?;
        measure.writer.bytes_written
    };
    let mut encoder = EncoderImpl { writer: VecWriter { inner: Vec::with_capacity(size as usize) }, config };
    value.encode(&mut encoder)?;
    Ok(encoder.writer.inner)
}
