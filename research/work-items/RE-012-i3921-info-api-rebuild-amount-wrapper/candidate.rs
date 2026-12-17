// Independently authored MIT; native quoted amount wrapper candidate.
#![allow(improper_ctypes)]
#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    struct Alloc;
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    unsafe impl GlobalAlloc for Alloc {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            if l.align() <= 16 && l.align() <= l.size() {
                _rjem_malloc(l.size())
            } else {
                _rjem_mallocx(l.size(), l.align().trailing_zeros() as i32)
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            let flags = if l.align() <= 16 && l.align() <= l.size() {
                0
            } else {
                l.align().trailing_zeros() as i32
            };
            _rjem_sdallocx(p, l.size(), flags)
        }
    }
    #[global_allocator]
    static ALLOC: Alloc = Alloc;
}
#[cfg(not(test))]
unsafe extern "Rust" {
    fn amount_text(value: f64) -> String;

}
#[inline(never)]
fn escape_text(out: &mut Vec<u8>, text: &str) {
    #[cfg(test)]
    if text == "<escape failure>" {
        panic!("controlled escape failure");
    }
    for b in text.bytes() {
        match b {
            b'"' | b'\\' => {
                out.push(b'\\');
                out.push(b);
            }
            8 => out.extend_from_slice(b"\\b"),
            9 => out.extend_from_slice(b"\\t"),
            10 => out.extend_from_slice(b"\\n"),
            12 => out.extend_from_slice(b"\\f"),
            13 => out.extend_from_slice(b"\\r"),
            0..=31 => {
                out.extend_from_slice(format!("\\u{b:04x}").as_bytes());
            }
            _ => out.push(b),
        }
    }
}
#[inline(always)]
fn quote(out: &mut Vec<u8>) {
    out.reserve(1);
    let len = out.len();
    unsafe {
        out.as_mut_ptr().add(len).write(b'"');
        out.set_len(len + 1);
    }
}
#[inline(always)]
fn write_string(text: &str, out: &mut &mut Vec<u8>) {
    quote(out);
    escape_text(out, text);
    quote(out);
}
#[no_mangle]
#[inline(never)]
pub unsafe fn quoted_amount(value: &f64, out: &mut &mut Vec<u8>) -> usize {
    let text = amount_text(*value);
    write_string(&text, out);
    0
}

#[cfg(test)]
thread_local! { static PAYLOAD: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) }; }
#[cfg(test)]
#[inline(never)]
unsafe fn amount_text(value: f64) -> String {
    assert_eq!(value.to_bits(), 0x8000000000000000, "input bits changed");
    PAYLOAD.with(|p| p.borrow().clone())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failure_ordering() {
        let mut out = b"prefix".to_vec();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
            quoted_amount(&0.0, &mut &mut out);
        }));
        assert!(result.is_err());
        assert_eq!(out, b"prefix");
        PAYLOAD.with(|p| *p.borrow_mut() = "<escape failure>".into());
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
            quoted_amount(&-0.0, &mut &mut out);
        }));
        assert!(result.is_err());
        assert_eq!(out, b"prefix\"");
    }
    #[test]
    fn capacity_and_encoding_boundaries() {
        let cases = [
            "",
            "0.0",
            "-12.345",
            "NaN",
            "inf",
            "-inf",
            "é雪",
            "\"\\",
            "\0\u{1f}\u{8}\t\n\u{c}\r",
        ];
        let expected = [
            "",
            "0.0",
            "-12.345",
            "NaN",
            "inf",
            "-inf",
            "é雪",
            "\\\"\\\\",
            "\\u0000\\u001f\\b\\t\\n\\f\\r",
        ];
        let mut count = 0;
        for (text, escaped) in cases.iter().zip(expected) {
            PAYLOAD.with(|p| *p.borrow_mut() = text.to_string());
            for cap in 0..80 {
                for prefix in [0, cap / 2, cap] {
                    let mut out = Vec::with_capacity(cap);
                    out.resize(prefix, b'x');
                    assert_eq!(unsafe { quoted_amount(&-0.0, &mut &mut out) }, 0);
                    let want = format!("{}\"{}\"", "x".repeat(prefix), escaped);
                    assert_eq!(out, want.as_bytes());
                    count += 1;
                }
            }
        }
        assert_eq!(count, 2160);
    }
}
