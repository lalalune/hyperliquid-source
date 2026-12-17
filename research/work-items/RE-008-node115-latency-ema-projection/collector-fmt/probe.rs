use std::fmt::{self, Write};

pub struct Sink<'a>(pub &'a mut Vec<u8>);

// Only the ownership and location of the optional error word are modeled.
#[repr(C)]
pub struct Adapter<'a, 'b> {
    sink: &'a mut Sink<'b>,
    formatter: &'a mut (),
    error: Option<Box<u8>>,
}

#[inline(never)]
fn escape(out: &mut Vec<u8>, text: &str) {
    for byte in text.bytes() {
        match byte {
            b'"' | b'\\' => out.extend([b'\\', byte]),
            b'\n' => out.extend(b"\\n"),
            b'\r' => out.extend(b"\\r"),
            b'\t' => out.extend(b"\\t"),
            8 => out.extend(b"\\b"),
            12 => out.extend(b"\\f"),
            0..=31 => {
                let hex = b"0123456789abcdef";
                out.extend([
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    hex[(byte >> 4) as usize],
                    hex[(byte & 15) as usize],
                ])
            }
            _ => out.push(byte),
        }
    }
}

impl Write for Adapter<'_, '_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        escape(self.sink.0, text);
        Ok(())
    }
}

#[no_mangle]
pub fn erase<'a>(a: &'a mut Adapter<'_, '_>) -> &'a mut dyn Write {
    a
}

#[test]
fn fragments() {
    let mut buf = vec![];
    let mut adapter = Adapter {
        sink: &mut Sink(&mut buf),
        formatter: &mut (),
        error: None,
    };
    let w = erase(&mut adapter);
    w.write_str("2026-01-02").unwrap();
    w.write_char('T').unwrap();
    write!(w, "{:02}:00:00", 1).unwrap();
    for c in ['"', '\n', 'é', '中', '🚤'] {
        w.write_char(c).unwrap();
    }
    drop(adapter);
    assert_eq!(buf, "2026-01-02T01:00:00\\\"\\né中🚤".as_bytes());
}
