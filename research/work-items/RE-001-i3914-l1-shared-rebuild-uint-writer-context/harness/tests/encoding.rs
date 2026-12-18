use std::io::{self, Write};
use uint_native_115::encode_uint;
use writer_context::Writer;
fn expected(n: u64) -> Vec<u8> {
    if n < 128 {
        return vec![n as u8];
    }
    let (marker, width) = if n < 256 {
        (0xcc, 1)
    } else if n < 65536 {
        (0xcd, 2)
    } else if n <= u32::MAX as u64 {
        (0xce, 4)
    } else {
        (0xcf, 8)
    };
    let mut v = vec![marker];
    v.extend_from_slice(&n.to_be_bytes()[8 - width..]);
    v
}
#[test]
fn exhaustive_u16_and_width_boundaries() {
    for n in (0..=65535).chain([65536, u32::MAX as u64, u32::MAX as u64 + 1, u64::MAX]) {
        let mut w = Writer(Vec::new());
        let marker = encode_uint(&mut &mut w, n).unwrap();
        assert_eq!(w.0, expected(n));
        assert_eq!(marker.to_u8(), w.0[0]);
    }
}
#[test]
fn prefixes_and_capacity_boundaries() {
    let values = [
        0,
        1,
        127,
        128,
        255,
        256,
        65535,
        65536,
        u32::MAX as u64,
        u32::MAX as u64 + 1,
        u64::MAX,
    ];
    for cap in 0..=32 {
        for len in 0..=cap {
            for n in values {
                let mut v = Vec::with_capacity(cap);
                v.resize(len, 0x5a);
                let prefix = v.clone();
                let mut w = Writer(v);
                encode_uint(&mut &mut w, n).unwrap();
                assert_eq!(&w.0[..len], prefix);
                assert_eq!(&w.0[len..], expected(n));
            }
        }
    }
}
struct Refuse {
    bytes: Vec<u8>,
    calls: usize,
    deny: usize,
}
impl Write for Refuse {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.write_all(b)?;
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn write_all(&mut self, b: &[u8]) -> io::Result<()> {
        let at = self.calls;
        self.calls += 1;
        if at == self.deny {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        self.bytes.extend_from_slice(b);
        Ok(())
    }
}
#[test]
fn dependency_failure_stage_and_retained_marker() {
    // A separate generic dependency instantiation: this is not injection into the
    // concrete Vec candidate or execution of node allocation failures.
    for n in [
        0,
        127,
        128,
        255,
        256,
        65535,
        65536,
        u32::MAX as u64,
        u64::MAX,
    ] {
        for deny in 0..=2 {
            let mut w = Refuse {
                bytes: vec![],
                calls: 0,
                deny,
            };
            let result = rmp::encode::write_uint(&mut w, n);
            if deny == 0 {
                assert!(matches!(
                    result,
                    Err(rmp::encode::ValueWriteError::InvalidMarkerWrite(_))
                ));
                assert!(w.bytes.is_empty())
            } else if deny == 1 && n >= 128 {
                assert!(matches!(
                    result,
                    Err(rmp::encode::ValueWriteError::InvalidDataWrite(_))
                ));
                assert_eq!(w.bytes, vec![expected(n)[0]])
            } else {
                assert!(result.is_ok());
                assert_eq!(w.bytes, expected(n))
            }
        }
    }
}
#[test]
fn representation_controls() {
    assert_ne!(expected(128), vec![128]);
    assert_ne!(expected(256), vec![0xcd, 0, 1]);
    assert_ne!(expected(65536), vec![0xcd, 0, 0]);
    assert_ne!(expected(0), vec![0xcc, 0]);
    assert_ne!(
        expected(u64::MAX),
        vec![0xd3, 255, 255, 255, 255, 255, 255, 255, 255]
    );
}
