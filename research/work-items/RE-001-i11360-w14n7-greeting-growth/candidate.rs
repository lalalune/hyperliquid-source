// SPDX-License-Identifier: MIT
use std::mem::MaybeUninit;
#[repr(C)]
pub struct Buffer { pub capacity: usize, pub pointer: *mut u8, pub length: usize }
#[repr(C)]
pub struct Encoder { pub config: [usize; 2], pub buffer: Buffer }
#[repr(C)]
pub struct Greeting { pub send_abci: bool, pub group: bool }
#[repr(C)]
pub struct EncodeResult { pub tag: usize, pub payload: MaybeUninit<[usize; 3]> }
extern "Rust" { #[cold] fn reserve(buffer: *mut Buffer, length: usize, additional: usize, align: usize, size: usize); }
#[inline(always)]
unsafe fn append(buffer: &mut Buffer, byte: u8) {
    if buffer.length == buffer.capacity { reserve(buffer, buffer.length, 1, 1, 1); }
    let length = buffer.length;
    buffer.pointer.add(length).write(byte);
    buffer.length = length + 1;
}
/// Caller supplies a valid buffer and reserve must preserve its initialized prefix.
#[no_mangle]
pub unsafe fn encode_greeting(value: &&Greeting, enc: &mut Encoder) -> EncodeResult {
    append(&mut enc.buffer, value.send_abci as u8);
    append(&mut enc.buffer, value.group as u8);
    append(&mut enc.buffer, 0);
    EncodeResult { tag: 8, payload: MaybeUninit::uninit() }
}
