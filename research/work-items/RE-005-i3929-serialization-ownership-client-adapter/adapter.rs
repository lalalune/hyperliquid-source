// Independently authored, MIT. ABI adapter observed in node #115.
#![no_std]
use core::{mem::MaybeUninit, ptr};
extern "C" {
    fn decode_client(out: *mut u8, reader: *mut u8);
}
/// Forward a decoder result without reading inactive success storage.
/// Safety: out provides 32 writable bytes, reader meets the external decoder's
/// contract, and decode_client initializes byte 0 and bytes 8..24 on tag 18,
/// and provides movable storage for the remaining error fields on other tags.
/// Only the tag is interpreted; payload padding may remain uninitialized.
/// The two storage regions do not alias.
#[no_mangle]
#[inline(never)]
pub unsafe extern "C" fn client_adapter(out: *mut u8, reader: *mut u8) -> *mut u8 {
    let mut temporary = MaybeUninit::<[u64; 4]>::uninit();
    let source = temporary.as_mut_ptr().cast::<u8>();
    decode_client(source, reader);
    let tag = ptr::read(source);
    let middle;
    if tag == 18 {
        middle = ptr::read_unaligned(source.add(8).cast::<MaybeUninit<core::arch::x86_64::__m128i>>());
    } else {
        ptr::copy_nonoverlapping(source.add(1), out.add(1), 7);
        middle = ptr::read_unaligned(source.add(8).cast::<MaybeUninit<core::arch::x86_64::__m128i>>());
        ptr::copy_nonoverlapping(source.add(24), out.add(24), 8);
    }
    ptr::write_unaligned(out.add(8).cast::<MaybeUninit<core::arch::x86_64::__m128i>>(), middle);
    ptr::write(out, tag);
    out
}
