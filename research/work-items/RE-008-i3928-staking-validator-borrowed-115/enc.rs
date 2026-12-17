// MIT. ABI models for opaque MessagePack writers, following the project's
// RE-004-i3913-fees-rmp-serializers-wave1 result layout.
#[cfg(not(test))]
use std::hint::black_box;
use std::io;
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
fn string(s: &mut Encoder, n: &str) -> Result<(), WriteError> {
    black_box((s, n));
    black_box(Ok(()))
}
#[cfg(not(test))]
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
// Only the fixed markers c2 and c3 reach this helper in this probe.
#[inline(never)]
fn marker(v: u8) -> u8 {
    if (0xc0..=0xdf).contains(&v) {
        v
    } else {
        0
    }
}
#[repr(C)]
pub struct ValidatorState {
    registered: [u32; 3],
    changed: [u32; 3],
    blocked: bool,
}
#[no_mangle]
pub fn validator_borrowed(x: &ValidatorState, s: &mut Encoder) -> Status {
    s.begin(3)?;
    (|| -> Status {
        s.key("register_time")?;
        time(s, "Time", &x.registered)
    })()?;
    (|| -> Status {
        s.key("last_signer_change_time")?;
        time(s, "Time", &x.changed)
    })()?;
    let blocked = x.blocked;
    (|| -> Result<(), WriteError> {
        s.key("delegations_blocked")?;
        let buf = &mut *s.buf;
        buf.try_reserve(1)
            .map_err(io::Error::from)
            .map_err(WriteError::Header)?;
        let b = marker(0xc2 | blocked as u8);
        buf.reserve(1);
        // reserve guarantees spare space. Initialize the byte before publishing it.
        unsafe {
            buf.as_mut_ptr().add(buf.len()).write(b);
            buf.set_len(buf.len() + 1)
        }
        Ok(())
    })()?;
    Ok(())
}
// Additional call sites keep helper arguments generic within one codegen unit.
pub fn nested(s: &mut Encoder, name: &str, v: &[u32; 3]) -> Status {
    time(s, name, v)
}
pub fn header(s: &mut Encoder, n: u32) -> Status {
    s.begin(n)
}
pub fn standalone_marker(v: u8) -> u8 {
    marker(v)
}
pub fn reserve_words(v: &mut Vec<u64>, n: usize) {
    v.reserve(n);
}

#[cfg(test)]
use tests::{array, map, string, time};
#[cfg(test)]
mod tests {
    use super::*;
    fn check(s: &mut Encoder) -> Result<(), WriteError> {
        s.config[1] += 1;
        if s.config[1] == s.config[0] {
            return Err(WriteError::Data(io::ErrorKind::Other.into()));
        }
        Ok(())
    }
    pub(super) fn map(s: &mut Encoder, n: u32) -> Written {
        check(s)?;
        s.buf.push(0x80 | n as u8);
        Ok(Marker::Small(n as u8))
    }
    pub(super) fn array(s: &mut Encoder, n: u32) -> Written {
        check(s)?;
        s.buf.push(0x90 | n as u8);
        Ok(Marker::Small(n as u8))
    }
    pub(super) fn string(s: &mut Encoder, name: &str) -> Result<(), WriteError> {
        check(s)?;
        s.buf.push(0xa0 | name.len() as u8);
        s.buf.extend_from_slice(name.as_bytes());
        Ok(())
    }
    pub(super) fn time(s: &mut Encoder, name: &str, v: &[u32; 3]) -> Status {
        assert_eq!(name, "Time");
        if check(s).is_err() {
            return Err(Error::Depth);
        }
        s.buf.push(match v {
            [1, 2, 3] => 0x11,
            [4, 5, 6] => 0x22,
            _ => panic!(),
        });
        Ok(())
    }
    const ROW: ValidatorState = ValidatorState {
        registered: [1, 2, 3],
        changed: [4, 5, 6],
        blocked: false,
    };
    const NAMED: &[u8] =
        b"\x83\xadregister_time\x11\xb7last_signer_change_time\x22\xb3delegations_blocked";
    #[test]
    fn layout_modes_and_growth() {
        assert_eq!(std::mem::offset_of!(Encoder, named), 11);
        assert_eq!(std::mem::offset_of!(ValidatorState, changed), 12);
        assert_eq!(std::mem::offset_of!(ValidatorState, blocked), 24);
        for (named, prefix) in [(true, NAMED), (false, &[0x93, 0x11, 0x22][..])] {
            for (blocked, byte) in [(true, 0xc3), (false, 0xc2)] {
                for cap in 0..=prefix.len() + 1 {
                    let mut buf = Vec::with_capacity(cap);
                    let mut s = Encoder {
                        buf: &mut buf,
                        config: [0; 3],
                        named,
                    };
                    assert!(validator_borrowed(&ValidatorState { blocked, ..ROW }, &mut s).is_ok());
                    assert_eq!(buf, [prefix, &[byte]].concat());
                }
            }
        }
    }
    #[test]
    fn errors_preserve_prefix() {
        for (failure, len) in [(1, 0), (2, 1), (3, 15), (4, 16), (5, 40), (6, 41)] {
            let mut buf = vec![];
            let mut s = Encoder {
                buf: &mut buf,
                config: [failure, 0, 0],
                named: true,
            };
            let result = validator_borrowed(&ROW, &mut s);
            if matches!(failure, 3 | 5) {
                assert!(matches!(result, Err(Error::Depth)));
            } else {
                assert!(matches!(result, Err(Error::Write(WriteError::Data(_)))));
            }
            assert_eq!(buf, &NAMED[..len]);
        }
    }
}
