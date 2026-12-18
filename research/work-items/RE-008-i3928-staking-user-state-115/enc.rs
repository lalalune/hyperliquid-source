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
fn map(s: &mut Encoder, n: u32) -> Written {
    black_box((s, n, 0));
    black_box(Ok(Marker::U32))
}
#[cfg(not(test))]
#[inline(never)]
fn array(s: &mut Encoder, n: u32) -> Written {
    black_box((s, n, 1));
    black_box(Ok(Marker::U32))
}
#[cfg(not(test))]
#[inline(never)]
fn uint(s: &mut Encoder, n: u64) -> Written {
    black_box((s, n));
    black_box(Ok(Marker::U64))
}
#[cfg(not(test))]
#[inline(never)]
fn time(s: &mut Encoder, name: &str, v: &[u32; 3]) -> Status {
    black_box((s, name, v));
    black_box(Ok(()))
}
impl Encoder {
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
    fn key(&mut self, k: u8) {
        if self.named {
            let buf = &mut self.buf;
            buf.reserve(1);
            let capacity = buf.capacity();
            let data = buf.as_mut_ptr();
            let len = buf.len();
            unsafe {
                // reserve(1) made one byte writable. Neither writing that byte nor
                // setting the length can change the allocation or capacity.
                data.add(len).write(0xa1);
                buf.set_len(len + 1);
                std::hint::assert_unchecked(capacity == buf.capacity());
            }
            let (p, n) = if capacity == len + 1 {
                std::hint::cold_path();
                buf.reserve(1);
                (buf.as_mut_ptr(), buf.len())
            } else {
                (data, len + 1)
            };
            unsafe {
                // The marker filled the last slot only on the reserve branch.
                // That branch refreshes the pointer before the second write.
                p.add(n).write(k);
                buf.set_len(n + 1);
            }
        }
    }
}
#[repr(C)]
pub struct Balance {
    b: u64,
    l: [u32; 3],
}
#[no_mangle]
pub fn user_state(x: &Balance, s: &mut Encoder) -> Status {
    let b = x.b;
    s.begin(((b != 0) as usize + (x.l[0] != 0) as usize) as u32)?;
    let writes: Result<(), WriteError> = (|| {
        if b != 0 {
            s.key(b'b');
            uint(s, b)?;
        }
        Ok(())
    })();
    writes?;
    if x.l[0] != 0 {
        (|| -> Status {
            s.key(b'l');
            time(s, "Time", &x.l)
        })()?;
    }
    Ok(())
}

// Keep the opaque newtype writer generic over its name at the ABI boundary.
pub fn nested(s: &mut Encoder, name: &str, v: &[u32; 3]) -> Status {
    time(s, name, v)
}

// Test doubles record call order in the buffer. Values are synthetic markers.
#[cfg(test)]
use tests::{array, map, time, uint};
#[cfg(test)]
mod tests {
    use super::*;
    pub(super) fn map(s: &mut Encoder, n: u32) -> Written {
        if s.config[0] == 1 {
            return Err(WriteError::Header(io::ErrorKind::Other.into()));
        }
        s.buf.push(0x80 | n as u8);
        Ok(Marker::Small(n as u8))
    }
    pub(super) fn array(s: &mut Encoder, n: u32) -> Written {
        s.buf.push(0x90 | n as u8);
        Ok(Marker::Small(n as u8))
    }
    pub(super) fn uint(s: &mut Encoder, n: u64) -> Written {
        if s.config[0] == 2 {
            return Err(WriteError::Data(io::ErrorKind::Other.into()));
        }
        assert_eq!(n, u64::MAX);
        s.buf.push(0x55);
        Ok(Marker::U64)
    }
    pub(super) fn time(s: &mut Encoder, name: &str, v: &[u32; 3]) -> Status {
        assert_eq!((name, *v), ("Time", [1, 2, 3]));
        if s.config[0] == 3 {
            return Err(Error::Depth);
        }
        s.buf.push(0x77);
        Ok(())
    }
    fn encoder(named: bool, failure: u8, cap: usize) -> Encoder {
        Encoder {
            buf: Vec::with_capacity(cap),
            config: [failure, 0, 0],
            named,
        }
    }
    #[test]
    fn layout_and_omissions() {
        assert_eq!(std::mem::offset_of!(Encoder, named), 27);
        assert_eq!(std::mem::offset_of!(Balance, l), 8);
        for (b, l, map, array) in [
            (0, 0, &[0x80][..], &[0x90][..]),
            (u64::MAX, 0, &[0x81, 0xa1, b'b', 0x55], &[0x91, 0x55]),
            (0, 1, &[0x81, 0xa1, b'l', 0x77], &[0x91, 0x77]),
            (
                u64::MAX,
                1,
                &[0x82, 0xa1, b'b', 0x55, 0xa1, b'l', 0x77],
                &[0x92, 0x55, 0x77],
            ),
        ] {
            for (named, expected) in [(true, map), (false, array)] {
                for cap in 0..=8 {
                    let mut s = encoder(named, 0, cap);
                    assert!(user_state(&Balance { b, l: [l, 2, 3] }, &mut s).is_ok());
                    assert_eq!(s.buf, expected);
                }
            }
        }
    }
    #[test]
    fn errors_preserve_prefix() {
        let x = Balance {
            b: u64::MAX,
            l: [1, 2, 3],
        };
        let mut s = encoder(true, 1, 1);
        assert!(matches!(
            user_state(&x, &mut s),
            Err(Error::Write(WriteError::Header(_)))
        ));
        assert!(s.buf.is_empty());
        s.config[0] = 2;
        assert!(matches!(
            user_state(&x, &mut s),
            Err(Error::Write(WriteError::Data(_)))
        ));
        assert_eq!(s.buf, [0x82, 0xa1, b'b']);
        let mut t = encoder(true, 3, 5);
        assert!(matches!(user_state(&x, &mut t), Err(Error::Depth)));
        assert_eq!(t.buf, [0x82, 0xa1, b'b', 0x55, 0xa1, b'l']);
    }
}
