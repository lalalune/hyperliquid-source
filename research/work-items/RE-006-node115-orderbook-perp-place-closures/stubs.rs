//! Cross-crate types for `lib_pie.rs`. Only size, alignment and "owns data whose
//! destructor may unwind" are modelled; nothing here claims target semantics.
#![forbid(unsafe_code)]

use core::hint::black_box;

/// Field whose destructor may unwind (keeps drop glue out of line and fallible).
pub struct UnwindDrop(pub u64);

impl Drop for UnwindDrop {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(self.0) == 0xdead_beef {
            panic!("drop");
        }
    }
}

/// Pending book event, 0x2c8 bytes.
pub enum Event2c8 {
    A(UnwindDrop),
    B([u8; 0x2b8], UnwindDrop),
}
const _: [(); 0x2c8] = [(); core::mem::size_of::<Event2c8>()];

/// Event of the scratch vector, 0x2b8 bytes.
pub enum Event2b8 {
    A(UnwindDrop),
    B([u8; 0x2a8], UnwindDrop),
}
const _: [(); 0x2b8] = [(); core::mem::size_of::<Event2b8>()];
