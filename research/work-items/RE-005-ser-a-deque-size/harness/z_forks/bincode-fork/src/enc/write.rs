//! ThinLTO comparison model for node #115, adapted from the RE-005
//! size-frontier-wave1 harness. The error names stand for layout only.
//! The counter uses checked release arithmetic, including separate marker
//! and payload writes in the ordered varint path.

pub enum EncodeError {
    UnexpectedEnd,
    LimitExceeded,
    Io { inner: usize, index: usize },
    InvalidCharEncoding,
    Other(&'static str),
    OtherString(String),
    ArrayLengthMismatch { required: usize, found: usize },
    Serde(String),
}
pub type Res = Result<(), EncodeError>;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Endian {
    Little,
    Big,
}

pub trait Writer {
    fn write(&mut self, bytes: &[u8]) -> Res;
}
pub struct SizeWriter {
    pub bytes_written: usize,
}
pub trait Encoder {
    type W: Writer;
    fn writer(&mut self) -> &mut Self::W;
}
#[repr(C)]
pub struct Sizer {
    pub config: [u64; 2],
    pub writer: SizeWriter,
}
impl Encoder for Sizer {
    type W = SizeWriter;
    #[inline]
    fn writer(&mut self) -> &mut SizeWriter {
        &mut self.writer
    }
}

pub trait Encode {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res;
}

#[inline(never)]
pub fn varint_u64_ordered<W: Writer>(w: &mut W, order: Endian, v: u64) -> Res {
    macro_rules! payload {
        ($marker:expr,$value:expr) => {{
            w.write(&[$marker])?;
            match order {
                Endian::Little => w.write(&$value.to_le_bytes()),
                Endian::Big => w.write(&$value.to_be_bytes()),
            }
        }};
    }
    match v {
        0..=250 => w.write(&[v as u8]),
        251..=65535 => payload!(251, (v as u16)),
        65536..=4294967295 => payload!(252, (v as u32)),
        _ => payload!(253, v),
    }
}
#[inline]
pub fn length_ordered<E: Encoder>(e: &mut E, n: usize) -> Res {
    varint_u64_ordered(e.writer(), Endian::Little, n as u64)
}

// The two overflow edges share the same source location in this loop.
impl Writer for SizeWriter {
    #[inline]
    fn write(&mut self, bytes: &[u8]) -> Res {
        self.bytes_written += bytes.len();
        Ok(())
    }
}

impl Encode for u8 {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        e.writer().write(&[*self])
    }
}
impl Encode for &u8 {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        (**self).encode(e)
    }
}
impl Encode for [u8; 20] {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        e.writer().write(self)
    }
}
impl<A: Encode, B: Encode> Encode for (A, B) {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        self.0.encode(e)?;
        self.1.encode(e)?;
        Ok(())
    }
}
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Limbs<T>(pub [T; 4]);
impl Encode for Limbs<u64> {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        for &word in &self.0 {
            varint_u64_ordered(e.writer(), Endian::Little, word)?;
        }
        Ok(())
    }
}
#[repr(C)]
pub struct Fields<A, B, C> {
    pub r: A,
    pub s: B,
    pub v: C,
}
impl<A: Encode, B: Encode, C: Encode> Encode for Fields<A, B, C> {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        self.r.encode(e)?;
        self.s.encode(e)?;
        self.v.encode(e)?;
        Ok(())
    }
}
