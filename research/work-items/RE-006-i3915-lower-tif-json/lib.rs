//! Independent model of #115's five-variant TIF JSON writer.
//! Only write_tif is compared. The two helper implementations are semantic
//! models at pinned external boundaries, not claims of helper byte identity.
#[derive(Clone, Copy, Debug)]
#[repr(u8)]
pub enum Tif {
    Alo,
    Ioc,
    Gtc,
    FrontendMarket,
    LiquidationMarket,
}
#[repr(C)]
pub struct Buffer {
    cap: usize,
    ptr: *mut u8,
    len: usize,
}
/// Grow an existing raw allocation. The writer uses only byte allocations.
///
/// # Safety
/// `buf` must own an allocation with the supplied size/alignment and capacity;
/// `len` must describe initialized elements. On return the allocation may move.
#[cold]
#[inline(never)]
#[no_mangle]
pub unsafe fn ob_tif_reserve(
    buf: &mut Buffer,
    len: usize,
    additional: usize,
    align: usize,
    size: usize,
) {
    assert!(size != 0);
    let minimum = if size == 1 {
        8
    } else if size <= 1024 {
        4
    } else {
        1
    };
    let cap = len
        .checked_add(additional)
        .unwrap()
        .max(buf.cap.checked_mul(2).unwrap())
        .max(minimum);
    let bytes = cap.checked_mul(size).unwrap();
    let layout = std::alloc::Layout::from_size_align(bytes, align).unwrap();
    let ptr = if buf.cap == 0 {
        std::alloc::alloc(layout)
    } else {
        std::alloc::realloc(
            buf.ptr,
            std::alloc::Layout::from_size_align_unchecked(buf.cap * size, align),
            bytes,
        )
    };
    if ptr.is_null() {
        std::alloc::handle_alloc_error(layout);
    }
    buf.ptr = ptr;
    buf.cap = cap;
}
impl Buffer {
    #[inline(always)]
    pub fn push(&mut self, b: u8) {
        unsafe {
            let len = self.len;
            if self.cap == len {
                ob_tif_reserve(self, len, 1, 1, 1);
            }
            self.ptr.add(self.len).write(b);
            self.len = self.len.wrapping_add(1);
        }
    }
}
#[inline(never)]
#[no_mangle]
pub fn ob_tif_escape(out: &mut Buffer, value: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in value.bytes() {
        let escape = match byte {
            b'"' => Some(b'"'),
            b'\\' => Some(b'\\'),
            b'\n' => Some(b'n'),
            b'\r' => Some(b'r'),
            b'\t' => Some(b't'),
            8 => Some(b'b'),
            12 => Some(b'f'),
            _ => None,
        };
        if let Some(code) = escape {
            out.push(b'\\');
            out.push(code);
        } else if byte < 32 {
            for c in *b"\\u00" {
                out.push(c);
            }
            out.push(HEX[(byte >> 4) as usize]);
            out.push(HEX[(byte & 15) as usize]);
        } else {
            out.push(byte);
        }
    }
}
#[inline(never)]
pub fn write_tif(value: Tif, out: &mut Buffer) {
    out.push(b'"');
    match value {
        Tif::Alo => ob_tif_escape(out, "Alo"),
        Tif::Ioc => ob_tif_escape(out, "Ioc"),
        Tif::Gtc => ob_tif_escape(out, "Gtc"),
        Tif::FrontendMarket => ob_tif_escape(out, "FrontendMarket"),
        Tif::LiquidationMarket => ob_tif_escape(out, "LiquidationMarket"),
    }
    out.push(b'"');
}

impl Buffer {
    pub fn from_vec(value: Vec<u8>) -> Self {
        let mut value = std::mem::ManuallyDrop::new(value);
        Self {
            cap: value.capacity(),
            ptr: value.as_mut_ptr(),
            len: value.len(),
        }
    }
    pub fn as_slice(&self) -> &[u8] {
        // Every safe constructor and push preserves allocation/length invariants.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}
impl Drop for Buffer {
    fn drop(&mut self) {
        // All publicly constructible buffers own a byte allocation from Vec.
        unsafe {
            drop(Vec::from_raw_parts(self.ptr, self.len, self.cap));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const CASES: [(Tif, &[u8]); 5] = [
        (Tif::Alo, b"\"Alo\""),
        (Tif::Ioc, b"\"Ioc\""),
        (Tif::Gtc, b"\"Gtc\""),
        (Tif::FrontendMarket, b"\"FrontendMarket\""),
        (Tif::LiquidationMarket, b"\"LiquidationMarket\""),
    ];
    #[test]
    fn every_variant_across_capacity_boundaries() {
        // Covers empty, full, one free byte, internal growth, and no growth.
        for (tif, expected) in CASES {
            for capacity in 0..=32 {
                for prefix in 0..=capacity {
                    let mut vec = Vec::with_capacity(capacity);
                    vec.resize(prefix, b'x');
                    let mut out = Buffer::from_vec(vec);
                    write_tif(tif, &mut out);
                    assert_eq!(&out.as_slice()[..prefix], vec![b'x'; prefix]);
                    assert_eq!(&out.as_slice()[prefix..], expected);
                }
            }
        }
    }
    #[test]
    fn concatenation_retains_existing_bytes() {
        let mut out = Buffer::from_vec(b"[".to_vec());
        for (i, (tif, _)) in CASES.iter().enumerate() {
            if i != 0 {
                out.push(b',');
            }
            write_tif(*tif, &mut out);
        }
        out.push(b']');
        assert_eq!(
            out.as_slice(),
            br#"["Alo","Ioc","Gtc","FrontendMarket","LiquidationMarket"]"#
        );
    }
    #[test]
    fn helper_escapes_controls_and_preserves_utf8() {
        let mut out = Buffer::from_vec(Vec::new());
        ob_tif_escape(&mut out, "\"\\\n\r\t\u{8}\u{c}\u{0}\u{1f}é");
        assert_eq!(
            out.as_slice(),
            "\\\"\\\\\\n\\r\\t\\b\\f\\u0000\\u001fé".as_bytes()
        );
    }
}
