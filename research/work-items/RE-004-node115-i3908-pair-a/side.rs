// MIT. Node #115, RE-004 #3908. Two-word SideMap writer.
#[cfg(not(test))]
#[path = "../RE-001-foundation-entry-2dba5e0/allocator.rs"]
mod allocator;
use std::io;
// The caller and element writers consume a tagged 24-byte result.
// Use a flat model so the extension error payload is stored before its tag.

#[repr(C)]
pub struct Writer<'a> {
    out: &'a mut Vec<u8>,
    config: [u8; 4],
    mode: u8,
}

#[derive(Debug)]
pub enum WriteError {
    Marker(io::Error),
    Data(io::Error),
}
#[derive(Debug)]
pub enum Status {
    Write(WriteError),
    Length,
    Model(&'static str),
    Depth,
    Success,
    Syntax(String),
}
struct Tuple<'a, 'b> {
    buf: Option<Vec<u8>>,
    ser: &'a mut Writer<'b>,
    len: u32,
}

#[inline(never)]
fn write_array_len(s: &mut Writer, len: u32) -> Result<u8, WriteError> {
    if len > 15 {
        return Err(WriteError::Marker(io::ErrorKind::InvalidInput.into()));
    }
    // Preserve the serializer pointer across this out-of-line ABI boundary.
    let s = std::hint::black_box(s);
    let code = 0x90 | len as u8;
    s.out.push(code);
    Ok(code)
}
#[inline(never)]
fn serialize_element(t: &mut Tuple, value: u64) -> Status {
    if let Some(buf) = &mut t.buf {
        if let Err(e) = write_array_len(t.ser, t.len) {
            return Status::Write(e);
        }
        for &b in buf.iter() {
            t.ser.out.push(b);
        }
        t.buf = None;
    }
    let v = &mut t.ser.out;
    match value {
        0..=127 => v.push(value as u8),
        128..=255 => v.extend_from_slice(&[0xcc, value as u8]),
        256..=65535 => {
            v.push(0xcd);
            v.extend_from_slice(&(value as u16).to_be_bytes());
        }
        65536..=4294967295 => {
            v.push(0xce);
            v.extend_from_slice(&(value as u32).to_be_bytes());
        }
        _ => {
            v.push(0xcf);
            v.extend_from_slice(&value.to_be_bytes());
        }
    }
    Status::Success
}
#[inline(never)]
fn finish(t: Tuple) -> Status {
    if let Some(b) = t.buf {
        t.ser.out.extend_from_slice(&b);
    }
    Status::Success
}
pub fn header(s: &mut Writer, n: u32) -> Result<u8, WriteError> {
    write_array_len(s, n)
}

impl Status {
    // Success has no payload. Suppress redundant drop glue for this variant only.
    fn into_result(self) -> Result<(), Self> {
        match self {
            s @ Status::Success => {
                std::mem::forget(s);
                Ok(())
            }
            e => Err(e),
        }
    }
}
#[inline(never)]
pub fn side_map(s: &mut Writer, name: &str, pair: &[u64; 2]) -> Status {
    if name == "_ExtStruct" {
        return Status::Model("expected i8 and bytes");
    }
    let buf = if s.mode == 2 {
        Some(Vec::new())
    } else {
        if let Err(e) = write_array_len(s, 2).map(|_| ()).map_err(Status::Write) {
            return e;
        }
        None
    };
    let mut t = Tuple {
        buf,
        ser: s,
        len: 2,
    };
    if let Err(e) = serialize_element(&mut t, pair[0]).into_result() {
        return e;
    }
    if let Err(e) = serialize_element(&mut t, pair[1]).into_result() {
        return e;
    }
    finish(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tuple_and_integer_widths() {
        assert_eq!(std::mem::size_of::<Status>(), 24);
        assert_eq!(std::mem::offset_of!(Writer<'_>, mode), 12);
        for mode in 0..=2 {
            for (pair, expected) in [
                ([0, 127], &b"\x92\0\x7f"[..]),
                ([128, 255], b"\x92\xcc\x80\xcc\xff"),
                ([256, 65535], b"\x92\xcd\x01\0\xcd\xff\xff"),
                (
                    [65536, 4294967295],
                    b"\x92\xce\0\x01\0\0\xce\xff\xff\xff\xff",
                ),
                (
                    [4294967296, u64::MAX],
                    b"\x92\xcf\0\0\0\x01\0\0\0\0\xcf\xff\xff\xff\xff\xff\xff\xff\xff",
                ),
            ] {
                let mut bytes = Vec::new();
                let mut s = Writer {
                    out: &mut bytes,
                    config: [0; 4],
                    mode,
                };
                assert!(matches!(
                    side_map(&mut s, "SideMap", &pair),
                    Status::Success
                ));
                assert_eq!(bytes, expected);
            }
        }
    }

    #[test]
    fn extension_discriminator() {
        let mut bytes = vec![42];
        let mut s = Writer {
            out: &mut bytes,
            config: [0; 4],
            mode: 2,
        };
        assert!(matches!(
            side_map(&mut s, "_ExtStruct", &[1, 2]),
            Status::Model("expected i8 and bytes")
        ));
        assert_eq!(s.out, &[42]);
        assert!(matches!(
            side_map(&mut s, "_ExtStrucu", &[1, 2]),
            Status::Success
        ));
        assert_eq!(s.out, &[42, 0x92, 1, 2]);
    }
}
