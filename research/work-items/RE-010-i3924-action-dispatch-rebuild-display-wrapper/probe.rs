//! Independently authored #115 nested display-name boundary; MIT.
//! Raw native-layout experiment, not a callable integrated node API.
#![no_std]
use core::{mem::MaybeUninit, ptr};
#[repr(C)]
pub struct Name { pub capacity: usize, pub data: *mut u8, pub length: usize }
#[repr(C, align(16))]
pub struct CoreReply { pub bytes: [MaybeUninit<u8>; 112] }
#[repr(C, align(16))]
pub struct Reply { pub prefix: [MaybeUninit<u8>; 16], pub payload: CoreReply }
unsafe extern "C" {
    fn name_allocate(size: usize) -> *mut u8;
    fn name_allocation_failed(alignment: usize, size: usize) -> !;
    fn display_core(out: *mut CoreReply, state: *mut u8, key: *const [u8;20], name: *mut Name);
}
/// # Safety
/// Input is a valid native-layout UTF-8 name, key and state satisfy the external
/// core contract, and output is writable and 16-byte aligned. The core consumes
/// the cloned allocation, including on ordinary errors. No Rust reference is
/// constructed over the partly initialized native result payload.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn display_wrapper(out: *mut Reply, input: *const Name, key: *const [u8;20], state: *mut u8) -> *mut Reply {
    unsafe {
        let length = (*input).length;
        let payload = ptr::addr_of_mut!((*out).payload);
        if length >= 101 {
            payload.cast::<u16>().write(0x158);
            payload.cast::<u8>().add(8).cast::<*const Name>().write(input);
            out.cast::<u8>().write(15);
            return out;
        }
        let data = if length == 0 { ptr::without_provenance_mut(1) } else {
            let input_data = (*input).data;
            let data = name_allocate(length);
            if data.is_null() { name_allocation_failed(1, length); }
            ptr::copy_nonoverlapping(input_data, data, length);
            data
        };
        let mut owned = Name { capacity: length, data, length };
        let mut reply = MaybeUninit::<CoreReply>::uninit();
        display_core(reply.as_mut_ptr(), state, key, &mut owned);
        if reply.as_ptr().cast::<u16>().read() == 0x1a2 {
            out.cast::<u8>().write(14);
        } else {
            ptr::copy_nonoverlapping(reply.as_ptr(), payload, 1);
            out.cast::<u8>().write(15);
        }
        out
    }
}
