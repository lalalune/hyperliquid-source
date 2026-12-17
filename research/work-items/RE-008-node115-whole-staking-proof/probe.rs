// MIT. ABI models for opaque MessagePack writers, following the project's
// RE-004-i3913-fees-rmp-serializers-wave1 result layout.
use std::{hint::black_box, io};
#[repr(C)]
pub struct Encoder<'a> {
    buf: &'a mut Vec<u8>,
    config: [u8; 3],
    named: bool,
}
pub enum WriteError {
    Header(io::Error),
    Data(io::Error),
}
pub enum Error {
    Write(WriteError),
    Length,
    Depth,
    Other,
    Message(String),
}
impl From<WriteError> for Error {
    fn from(e: WriteError) -> Self {
        Self::Write(e)
    }
}
pub enum Marker {
    Small(u8),
    U8,
    U16,
    U32,
    U64,
}
type Written = Result<Marker, WriteError>;
type Status = Result<(), Error>;
#[inline(never)]
fn map(s: &mut Encoder, n: u32) -> Written {
    black_box((s, n, 0));
    black_box(Ok(Marker::U32))
}
#[inline(never)]
fn array(s: &mut Encoder, n: u32) -> Written {
    black_box((s, n, 1));
    black_box(Ok(Marker::U32))
}
#[inline(never)]
fn uint(s: &mut Encoder, n: u64) -> Written {
    black_box((s, n));
    black_box(Ok(Marker::U64))
}
#[inline(never)]
fn string(s: &mut Encoder, n: &str) -> Result<(), WriteError> {
    black_box((s, n));
    black_box(Ok(()))
}
#[inline(never)]
fn time(s: &mut Encoder, name: &str, v: &[u32; 3]) -> Status {
    black_box((s, name, v));
    black_box(Ok(()))
}
impl Encoder<'_> {
    #[inline(always)]
    fn begin(&mut self, n: u32) -> Status {
        if self.named {
            map(self, n)?;
        } else {
            array(self, n)?;
        }
        Ok(())
    }
    #[inline(always)]
    fn key(&mut self, k: &str) -> Result<(), WriteError> {
        if self.named {
            string(self, k)?;
        }
        Ok(())
    }
}
extern "Rust" {
    fn hex<'a>(out: &'a mut [u8], input: &[u8], trim: bool) -> &'a str;
}
#[inline(always)]
fn address(s: &mut Encoder, v: &[u8; 20]) -> Result<(), WriteError> {
    let mut buf = [0; 42];
    // ABI-only extern. The modeled formatter borrows the 2 + 2*20 byte
    // output and returns a valid string within it. This object is never linked.
    string(s, unsafe { hex(&mut buf, v, false) })
}
#[repr(C)]
pub struct Retired {
    round: u64,
    validator: [u8; 20],
}
#[no_mangle]
pub fn retired(x: &Retired, s: &mut Encoder) -> Status {
    s.begin(2)?;
    let writes: Result<(), WriteError> = (|| {
        s.key("validator")?;
        address(s, &x.validator)?;
        s.key("last_epoch_round")?;
        uint(s, x.round)?;
        Ok(())
    })();
    Ok(writes?)
}
#[repr(C)]
pub struct Pair(u64, u64);
#[no_mangle]
pub fn pair(x: &Pair, s: &mut Encoder) -> Status {
    s.begin(2)?;
    let writes: Result<(), WriteError> = (|| {
        s.key("e")?;
        uint(s, x.0)?;
        s.key("t")?;
        uint(s, x.1)?;
        Ok(())
    })();
    Ok(writes?)
}
#[repr(C)]
pub struct Balance {
    b: u64,
    l: [u32; 3],
}
#[no_mangle]
pub fn balance(x: &Balance, s: &mut Encoder) -> Status {
    let b = x.b;
    s.begin(((b != 0) as usize + (x.l[0] != 0) as usize) as u32)?;
    let writes: Result<(), WriteError> = (|| {
        if b != 0 {
            s.key("b")?;
            uint(s, b)?;
        }
        Ok(())
    })();
    writes?;
    if x.l[0] != 0 {
        (|| -> Status {
            s.key("l")?;
            time(s, "Time", &x.l)
        })()?;
    }
    Ok(())
}

// Keep the opaque newtype writer generic over its name at the ABI boundary.
pub fn nested(s: &mut Encoder, name: &str, v: &[u32; 3]) -> Status {
    time(s, name, v)
}
