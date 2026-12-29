// Inferred pretty JSON serializer. The comparison covers target::begin.
#[cfg(test)]
#[path = "../tests/fixtures.rs"]
mod fixtures;
#[cfg(test)]
mod tests;

#[repr(C)]
pub struct Serializer<'a> {
    buf: &'a mut Vec<u8>,
    indent: &'a [u8],
    depth: usize,
    has_value: bool,
}

#[repr(C)]
pub struct Compound<'a, 'b> {
    tag: u8,
    state: u8,
    ser: &'a mut Serializer<'b>,
}

// Behavioral model of the out-of-line string fragment writer.
mod writer {
    const fn escapes() -> [u8; 256] {
        let mut table = [0; 256];
        let mut i = 0;
        while i < 32 {
            table[i] = b'u';
            i += 1;
        }
        table[8] = b'b';
        table[9] = b't';
        table[10] = b'n';
        table[12] = b'f';
        table[13] = b'r';
        table[34] = b'"';
        table[92] = b'\\';
        table
    }

    static ESCAPE: [u8; 256] = escapes();
    static HEX: &[u8; 16] = b"0123456789abcdef";

    #[inline(never)]
    #[no_mangle]
    pub fn escape(buf: &mut Vec<u8>, key: &[u8]) {
        #[cfg(test)]
        super::fixtures::on_escape(buf, key);
        let mut start = 0;
        for (i, &byte) in key.iter().enumerate() {
            let code = ESCAPE[byte as usize];
            if code == 0 {
                continue;
            }
            buf.extend_from_slice(&key[start..i]);
            if code == b'u' {
                let hi = HEX[(byte >> 4) as usize];
                let lo = HEX[(byte & 15) as usize];
                buf.extend_from_slice(&[b'\\', b'u', b'0', b'0', hi, lo]);
            } else {
                buf.extend_from_slice(&[b'\\', code]);
            }
            start = i + 1;
        }
        buf.extend_from_slice(&key[start..]);
    }
}

mod target {
    use super::*;
    use std::mem::MaybeUninit;

    // Explicit track_caller argument for the pinned core routine. Preserve
    // the node's diagnostic without depending on the local build path.
    #[repr(C)]
    struct Location {
        file: &'static str,
        line: u32,
        column: u32,
    }

    const OPEN: Location = Location {
        file: "/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs",
        line: 2022,
        column: 9,
    };

    extern "Rust" {
        #[link_name = "_RNvNtNtCsgEmfK2I1SDS_4core9panicking11panic_const24panic_const_add_overflow"]
        fn add_overflow(location: &'static Location) -> !;
    }

    #[inline(always)]
    fn append(buf: &mut Vec<u8>, bytes: &[u8]) {
        #[cfg(test)]
        let old_cap = buf.capacity();
        buf.reserve(bytes.len());
        #[cfg(test)]
        if !bytes.is_empty() {
            fixtures::on_append(buf, old_cap, bytes);
        }
        let len = buf.len();
        // SAFETY: reserve guarantees enough spare space and a representable
        // sum. The shared source cannot overlap this exclusive Vec allocation.
        // Publish the new length only after initializing the entire tail.
        unsafe {
            if !bytes.is_empty() {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf.as_mut_ptr().add(len), bytes.len());
            }
            buf.set_len(len.unchecked_add(bytes.len()));
        }
    }

    #[inline(always)]
    fn open(s: &mut Serializer) {
        if s.depth == usize::MAX {
            // SAFETY: on this compiler the implicit caller location is a
            // static pointer to the file slice followed by two u32 fields.
            unsafe { add_overflow(&OPEN) }
        }
        let buf = &mut *s.buf;
        s.depth = s.depth.wrapping_add(1); // overflow excluded above
        s.has_value = false;
        append(buf, b"{");
    }

    #[no_mangle]
    pub fn begin<'a, 'b>(
        out: &mut MaybeUninit<Compound<'a, 'b>>,
        s: &'a mut Serializer<'b>,
        key: &[u8; 4],
    ) {
        open(s);
        append(s.buf, b"\n");
        for _ in 0..s.depth {
            append(s.buf, s.indent);
        }
        append(s.buf, b"\"");
        writer::escape(s.buf, key);
        append(s.buf, b"\"");
        append(s.buf, b": ");
        open(s);
        out.write(Compound { tag: 0, state: 1, ser: s });
    }
}

fn main() {}
