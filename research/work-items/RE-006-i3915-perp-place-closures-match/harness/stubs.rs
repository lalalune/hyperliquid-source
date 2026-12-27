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

/// Pending book event, 0x2b8 bytes; its drop calls the drop of the field at offset 0.
#[repr(C)]
pub struct Pending(pub UnwindDrop, pub [u64; 0x2b0 / 8]);
const _: [(); 0x2b8] = [(); core::mem::size_of::<Pending>()];

/// Event of the scratch vector: another type of the same size and drop.
#[repr(C)]
pub struct Scratch(pub UnwindDrop, pub [u64; 0x2b0 / 8]);
const _: [(); 0x2b8] = [(); core::mem::size_of::<Scratch>()];
