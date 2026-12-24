use std::hint::black_box;

/// 0x78 bytes. Its real constructor at 0x595ac30 is wave 25.
pub struct HeightLiner {
    words: [u64; 15],
}

impl HeightLiner {
    /// Stand-in for 0x595ac30.
    #[inline(never)]
    pub fn new(run: &str, name: &str, start: u64, keep_old_files: bool) -> Self {
        unsafe { crate::opaque(run.as_ptr()) };
        black_box((name, keep_old_files));
        Self {
            words: black_box([start; 15]),
        }
    }
}
