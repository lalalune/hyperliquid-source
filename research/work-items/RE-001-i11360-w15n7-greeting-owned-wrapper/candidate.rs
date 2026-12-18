// SPDX-License-Identifier: MIT
// Independent owned-greeting wrapper. External functions are explicit ABI boundaries.
#![allow(dead_code)]
#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Error {
    E0([u64;3]), E1([u64;3]), E2([u64;3]), E3([u64;3]),
    E4([u64;3]), E5([u64;3]), E6([u64;3]), E7([u64;3]),
}
#[repr(C)]
pub struct Buffer { pub capacity: usize, pub pointer: *mut u8, pub length: usize }
#[repr(C)]
pub struct Encoder { pub config: Config, pub buffer: Buffer }
unsafe extern "Rust" {
    fn allocate(size: usize) -> *mut u8;
    fn allocation_failure(align: usize, size: usize) -> !;

    fn writer_boundary(value: &&[u8;2], encoder: &mut Encoder) -> Result<(),Error>;
}
unsafe extern "C" { fn release(pointer: *mut u8, size: usize, align: usize); }
#[derive(Clone,Copy)]
pub struct Config { pub a:u64, pub b:u64 }
impl Drop for Buffer {
    fn drop(&mut self) { if self.capacity != 0 { unsafe { release(self.pointer,self.capacity,0) } } }
}
#[inline(never)]
fn writer(value: &&[u8;2], encoder: &mut Encoder) -> Result<(),Error> {
    unsafe { writer_boundary(value,encoder) }
}
#[unsafe(no_mangle)]
#[inline(never)]
pub fn greeting_owned(value: &[u8;2], config: Config) -> Result<Buffer,Error> {
    let pointer = unsafe { allocate(3) };
    if pointer.is_null() { unsafe { allocation_failure(1,3) } }
    let mut encoder = Encoder { buffer: Buffer { capacity:3,pointer,length:0 }, config };
    match writer(&value, &mut encoder) {
        Ok(()) => Ok(encoder.buffer),
        Err(e) => Err(e),
    }
}
