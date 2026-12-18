// MIT. Independently authored native descriptor reader for node #115.
extern crate dynamic_tail as dynamic;

#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct RawToken(pub [u8; 40]);

impl RawToken {
    unsafe fn word(&self, offset: usize) -> u64 {
        self.0.as_ptr().add(offset).cast::<u64>().read_unaligned()
    }
    unsafe fn bytes(&self) -> &[u8] {
        std::slice::from_raw_parts(self.word(16) as *const u8, self.word(24) as usize)
    }
}

/// Borrowed native-layout input. Only initialized tags 0..9 are supported.
/// For 1/2/6, +16/+24 must describe a live, non-null Rust byte slice, disjoint
/// from the destination allocation. All 40 descriptor bytes must be readable.
/// The caller owns the descriptor and backing bytes. It must not pass a captured
/// allocation to Rust's allocator. Successful allocation is a premise.
#[no_mangle]
#[inline(never)]
pub unsafe fn raw_words(out: &mut Vec<[u8;32]>, token: &RawToken) {
    match token.0[0] {
        0 => {
            let mut word = [0;32];
            word[12..].copy_from_slice(&token.0[1..21]);
            out.push(word);
        }
        1 => {
            let bytes = token.bytes();
            let count = bytes.len().wrapping_add(31) / 32;
            let last = if bytes.len() % 32 == 0 { 32 } else { bytes.len() % 32 };
            for i in 0..count {
                let take = if i + 1 == count { last } else { 32 };
                let start = i * 32;
                let mut word = [0;32];
                word[..take].copy_from_slice(&bytes[start..start + take]);
                out.push(word);
            }
        }
        2 | 6 => dynamic::append_dynamic_bytes(out, token.bytes()),
        3 | 4 => {
            let mut word = [0;32];
            for i in 0..4 {
                word[i*8..i*8+8].copy_from_slice(&token.word(32-i*8).to_be_bytes());
            }
            out.push(word);
        }
        5 => {
            let mut word = [0;32];
            word[31] = token.0[1];
            out.push(word);
        }
        // Native formatting/panic metadata is not reconstructed here. Preserve
        // the no-write unwind edge for compound tokens, without inspecting them.
        _ => panic!("compound token at raw word boundary"),
    }
}
