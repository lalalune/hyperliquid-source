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
type Status = Result<(), Error>;
#[cfg(not(test))]
#[inline(never)]
fn time(s: &mut Encoder, name: &str, v: &[u32; 3]) -> Status {
    black_box((s, name, v));
    black_box(Ok(()))
}
// Only the fixed markers c2 and c3 reach this helper here.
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
impl Encoder {
    #[inline(always)]
    // SAFETY: if present, cached must be the current Vec data pointer,
    // with no intervening reallocation. All three keys fit fixstr.
    unsafe fn key(&mut self, k: &str, cached: Option<*mut u8>) -> usize {
        if self.named {
            let buf = &mut self.buf;
            let len = buf.len();
            let capacity = buf.capacity();
            let (len, capacity, data) = if capacity == len {
                std::hint::cold_path();
                buf.reserve(1);
                (buf.len(), buf.capacity(), buf.as_mut_ptr())
            } else {
                (len, capacity, cached.unwrap_or_else(|| buf.as_mut_ptr()))
            };
            unsafe {
                // The capacity check guarantees a spare byte. Setting the length cannot change
                // the pointer or capacity. All keys fit the fixstr length field.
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
                n + k.len()
            }
        } else {
            self.buf.len()
        }
    }
}
#[no_mangle]
pub fn validator_owned(x: &ValidatorState, s: &mut Encoder) -> Status {
    // Only the full case needs to reserve one byte. Re-read the length
    // after any growth and initialize the header before publishing it.
    let named = s.named;
    let n = s.buf.len();
    let full = s.buf.capacity() == n;
    let hdr = if named { 0x83 } else { 0x93 };
    let n = if full {
        std::hint::cold_path();
        s.buf.reserve(1);
        s.buf.len()
    } else {
        n
    };
    let data = s.buf.as_mut_ptr();
    unsafe {
        data.add(n).write(hdr);
        s.buf.set_len(n + 1);
    }

    // Only set_len intervened since writing the header. Growth inside key
    // always discards the cached pointer. Nested calls may reallocate.
    unsafe {
        s.key("register_time", Some(data));
    }
    time(s, "Time", &x.registered)?;
    let changed = &x.changed;
    unsafe {
        s.key("last_signer_change_time", None);
    }
    time(s, "Time", changed)?;
    let blocked = x.blocked;
    let mut n = unsafe { s.key("delegations_blocked", None) };
    if s.buf.capacity() == n {
        std::hint::cold_path();
        s.buf.reserve(1);
        n = s.buf.len();
    }
    // n is the current length and there is room for the marker.
    let b = marker(0xc2 | blocked as u8);
    unsafe {
        s.buf.as_mut_ptr().add(n).write(b);
        s.buf.set_len(n + 1);
    }
    Ok(())
}
// Additional call sites keep helper arguments generic within one codegen unit.
pub fn nested(s: &mut Encoder, name: &str, v: &[u32; 3]) -> Status {
    time(s, name, v)
}
pub fn reserve_words(v: &mut Vec<u64>, n: usize) {
    v.reserve(n);
}
pub fn standalone_marker(v: u8) -> u8 {
    marker(v)
}
#[cfg(test)]
use tests::time;
#[cfg(test)]
mod tests {
    use super::*;
    pub(super) fn time(s: &mut Encoder, name: &str, v: &[u32; 3]) -> Status {
        s.config[1] += 1;
        if s.config[0] == s.config[1] {
            return Err(Error::Depth);
        }
        assert_eq!(name, "Time");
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
        assert_eq!(std::mem::offset_of!(Encoder, named), 27);
        assert_eq!(std::mem::offset_of!(ValidatorState, changed), 12);
        assert_eq!(std::mem::offset_of!(ValidatorState, blocked), 24);
        for (named, prefix) in [(true, NAMED), (false, &[0x93, 0x11, 0x22][..])] {
            for (blocked, byte) in [(true, 0xc3), (false, 0xc2)] {
                for cap in 0..=prefix.len() + 1 {
                    let buf = Vec::with_capacity(cap);
                    let mut s = Encoder {
                        buf,
                        config: [0; 3],
                        named,
                    };
                    assert!(validator_owned(&ValidatorState { blocked, ..ROW }, &mut s).is_ok());
                    assert_eq!(s.buf, [prefix, &[byte]].concat());
                }
            }
        }
    }
    #[test]
    fn errors_preserve_prefix() {
        for (failure, len) in [(1, 15), (2, 40)] {
            let buf = vec![];
            let mut s = Encoder {
                buf,
                config: [failure, 0, 0],
                named: true,
            };
            let result = validator_owned(&ROW, &mut s);
            assert!(matches!(result, Err(Error::Depth)));
            assert_eq!(s.buf, &NAMED[..len]);
        }
    }
}
