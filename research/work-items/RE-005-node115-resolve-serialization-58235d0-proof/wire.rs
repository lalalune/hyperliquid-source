#![forbid(unsafe_code)]
// MIT. Writer and harness adapted from the two packets credited in README.md.
// Only the error discriminant and opaque 24-byte payload cross this boundary.
#[repr(u64)]
#[allow(dead_code)]
enum Tag {
    A,
    B,
    C,
    D,
    E,
    F,
    G,
    H,
}
#[repr(C)]
pub struct EncodeError {
    tag: Tag,
    payload: Payload,
}
type Payload = [std::mem::MaybeUninit<usize>; 3];
#[derive(Clone, Copy)]
pub struct Configuration {
    pub limit: Option<usize>,
}

pub trait Writer {
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError>;
}

pub struct VecWriter {
    pub inner: Vec<u8>,
}

impl VecWriter {
    #[inline(always)]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            inner: Vec::with_capacity(cap),
        }
    }

    #[inline(always)]
    pub fn collect(self) -> Vec<u8> {
        self.inner
    }
}

impl Writer for VecWriter {
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        self.inner.extend_from_slice(bytes);
        Ok(())
    }
}

pub struct EncoderImpl<W: Writer, C> {
    pub writer: W,
    pub config: C,
}

impl<W: Writer, C> EncoderImpl<W, C> {
    #[inline(always)]
    pub fn into_writer(self) -> W {
        self.writer
    }
}

pub trait Encoder {
    type W: Writer;
    fn writer(&mut self) -> &mut Self::W;
}

impl<W: Writer, C> Encoder for EncoderImpl<W, C> {
    type W = W;

    #[inline]
    fn writer(&mut self) -> &mut Self::W {
        &mut self.writer
    }
}

pub trait Encode {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError>;
}

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
struct Header(u8, std::cell::Cell<bool>);

type Status = Result<(), EncodeError>;

#[inline(never)]
fn word<E: Encoder>(x: &u32, out: &mut E) -> Status {
    let v = *x;
    if v < 251 {
        out.writer().write(&[v as u8])
    } else if v <= 65535 {
        out.writer().write(&[251])?;
        out.writer().write(&(v as u16).to_le_bytes())
    } else {
        out.writer().write(&[252])?;
        out.writer().write(&v.to_le_bytes())
    }
}
impl Encode for Header {
    #[inline(always)]
    fn encode<E: Encoder>(&self, out: &mut E) -> Status {
        out.writer().write(&[self.0])?;
        if self.1.get() {
            word(&1, out)?;
        } else {
            word(&0, out)?;
        }
        out.writer().write(&[0])
    }
}

#[inline(never)]
fn reserve<T>(v: &mut Vec<T>, n: usize) {
    v.reserve(n)
}
// Keep variable capacity, multiple element layouts and the general u32 writer visible to ThinLTO.
fn main() {
    std::hint::black_box((
        buffer as *const (),
        word::<EncoderImpl<VecWriter, Configuration>> as *const (),
        header as *const (),
        reserve::<()> as *const (),
        reserve::<[u64; 256]> as *const (),
        reserve::<u64> as *const (),
    ));
}

#[inline(never)]
fn header(x: &Header, config: Configuration) -> Frame {
    let flag = x.1.get();
    let mut w = EncoderImpl {
        writer: VecWriter::with_capacity(3),
        config,
    };
    let result = Header(x.0, flag.into()).encode(&mut w);

    match result {
        Err(e) => match e.tag {
            Tag::A => Frame::A(e.payload),
            Tag::B => Frame::B(e.payload),
            Tag::C => Frame::C(e.payload),
            Tag::D => Frame::D(e.payload),
            Tag::E => Frame::E(e.payload),
            Tag::F => Frame::F(e.payload),
            Tag::G => Frame::G(e.payload),
            Tag::H => Frame::H(e.payload),
        },
        Ok(()) => Frame::Bytes(w.writer.collect()),
    }
}
#[repr(u64)]
#[allow(dead_code)]
enum Frame {
    A(Payload),
    B(Payload),
    C(Payload),
    D(Payload),
    E(Payload),
    F(Payload),
    G(Payload),
    H(Payload),
    Bytes(Vec<u8>),
}
#[inline(never)]
fn buffer(n: usize, input: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(n);
    bytes.extend_from_slice(input);
    bytes
}

#[test]
fn all_frames() {
    for byte in 0..=u8::MAX {
        for flag in [false, true] {
            let input = Header(byte, flag.into());
            match header(&input, Configuration { limit: None }) {
                Frame::Bytes(v) => assert_eq!(v, [byte, u8::from(flag), 0]),
                _ => panic!("unexpected encoding failure"),
            }
        }
    }
}
