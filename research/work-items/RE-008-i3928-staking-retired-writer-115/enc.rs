// MIT. ABI models for opaque MessagePack writers, following the project's
// RE-004-i3913-fees-rmp-serializers-wave1 result layout.
#[cfg(not(test))]
use std::hint::black_box;
use std::io;
#[repr(C)]
pub struct Encoder {
    buf: Vec<u8>,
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
#[cfg(not(test))]
#[inline(never)]
fn uint(s: &mut Encoder, n: u64) -> Written {
    black_box((s, n));
    black_box(Ok(Marker::U64))
}
#[cfg(not(test))]
#[inline(never)]
fn string(s: &mut Encoder, n: &str) -> Result<(), WriteError> {
    black_box((s, n));
    black_box(Ok(()))
}
impl Encoder {
    #[inline(always)]
    fn key(&mut self, k: &str) {
        if self.named {
            let buf = &mut self.buf;
            buf.reserve(1);
            let len = buf.len();
            let capacity = buf.capacity();
            let data = buf.as_mut_ptr();
            unsafe {
                // reserve(1) made a byte available. Setting the length cannot change
                // the pointer or capacity. Both keys fit the fixstr length field.
                data.add(len).write(0xa0 | k.len() as u8);
                buf.set_len(len + 1);
                std::hint::assert_unchecked(capacity == buf.capacity() && data == buf.as_mut_ptr());
            }
            let (p, n) = if capacity.wrapping_sub(len + 1) < k.len() {
                std::hint::cold_path();
                buf.reserve(k.len());
                (buf.as_mut_ptr(), buf.len())
            } else {
                (data, len + 1)
            };
            unsafe {
                // len + 1 <= capacity, so the remaining-space check cannot wrap.
                // Refresh the pointer after reserve. Key storage is disjoint.
                std::ptr::copy_nonoverlapping(k.as_ptr(), p.add(n), k.len());
                buf.set_len(n + k.len());
            }
        }
    }
}
#[cfg(not(test))]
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
    // Only the full case needs to reserve one byte. Re-read the length
    // after any growth and initialize the header before publishing it.
    let named = s.named;
    let n = s.buf.len();
    let full = s.buf.capacity() == n;
    let hdr = if named { 0x82 } else { 0x92 };
    if full {
        std::hint::cold_path();
        s.buf.reserve(1);
    }
    let n = s.buf.len();
    unsafe {
        s.buf.as_mut_ptr().add(n).write(hdr);
        s.buf.set_len(n + 1);
    }
    let addr = &x.validator;

    s.key("validator");
    address(s, addr)?;
    s.key("last_epoch_round");
    uint(s, x.round)?;
    Ok(())
}
#[cfg(test)]
use tests::{hex, string, uint};

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write;
    pub(super) unsafe fn hex<'a>(out: &'a mut [u8], input: &[u8], trim: bool) -> &'a str {
        assert_eq!((out.len(), input.len(), trim), (42, 20, false));
        assert_eq!(out, [0; 42]);
        let mut text = String::from("0x");
        for byte in input {
            write!(text, "{byte:02x}").unwrap();
        }
        out.copy_from_slice(text.as_bytes());
        std::str::from_utf8(out).unwrap()
    }
    pub(super) fn string(s: &mut Encoder, value: &str) -> Result<(), WriteError> {
        if s.config[0] == 1 {
            return Err(WriteError::Data(io::ErrorKind::Other.into()));
        }
        s.buf.extend_from_slice(value.as_bytes());
        Ok(())
    }
    pub(super) fn uint(s: &mut Encoder, value: u64) -> Written {
        if s.config[0] == 2 {
            return Err(WriteError::Header(io::ErrorKind::Other.into()));
        }
        s.buf.extend_from_slice(&value.to_be_bytes());
        Ok(Marker::U64)
    }
    fn encoder(named: bool, failure: u8, cap: usize) -> Encoder {
        Encoder {
            buf: Vec::with_capacity(cap),
            config: [failure, 0, 0],
            named,
        }
    }
    const ROW: Retired = Retired {
        round: u64::MAX,
        validator: [0x0a; 20],
    };
    #[test]
    fn both_modes_and_capacity_boundaries() {
        assert_eq!(std::mem::offset_of!(Encoder, named), 27);
        assert_eq!(std::mem::offset_of!(Retired, validator), 8);
        for named in [false, true] {
            let mut expected = if named {
                b"\x82\xa9validator".to_vec()
            } else {
                vec![0x92]
            };
            expected.extend_from_slice(b"0x0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a");
            if named {
                expected.extend_from_slice(b"\xb0last_epoch_round");
            }
            expected.extend_from_slice(&[0xff; 8]);
            for cap in 0..=expected.len() + 1 {
                let mut s = encoder(named, 0, cap);
                assert!(retired(&ROW, &mut s).is_ok());
                assert_eq!(s.buf, expected);
            }
        }
    }
    #[test]
    fn writes_stop_at_first_error() {
        let mut a = encoder(true, 1, 2);
        assert!(matches!(
            retired(&ROW, &mut a),
            Err(Error::Write(WriteError::Data(_)))
        ));
        assert_eq!(a.buf, b"\x82\xa9validator");
        let mut b = encoder(true, 2, 54);
        assert!(matches!(
            retired(&ROW, &mut b),
            Err(Error::Write(WriteError::Header(_)))
        ));
        assert!(b.buf.ends_with(b"\xb0last_epoch_round"));
    }
}
