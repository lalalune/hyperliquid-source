use alloy_primitives::Bytes;
use constructor::{leaf, Root};
use std::io::{BufWriter, Write};
type Stream = BufWriter<blake3::Hasher>;
#[repr(C)]
pub struct Node<'a> {
    tag: i64,
    stream: &'a mut Stream,
}

#[inline(always)]
fn emit(out: &mut Stream, value: &[u8]) {
    if let Err(e) = out.write_all(value) {
        eprintln!("hash error: {}", e);
    }
}
#[inline(never)]
fn append(out: &mut Stream, value: &[u8]) {
    emit(out, &value.len().to_le_bytes());
    emit(out, value);
}

pub trait Leaf {
    fn visit(&self, out: &mut Node) -> u8;
    fn fresh(&self) -> Root;
}
impl Leaf for Bytes {
    fn visit(&self, out: &mut Node) -> u8 {
        if out.tag != i64::MIN {
            return 0;
        }
        append(out.stream, self.as_ref());
        4
    }
    fn fresh(&self) -> Root {
        leaf()
    }
}
#[no_mangle]
pub fn label(value: &Bytes) -> &dyn Leaf {
    value
}
