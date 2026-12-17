// Independently authored comparison harness for node115 0x169e5a0.
// Opaque payload/callee boundary: compiled to an object, never executed.
extern crate alloc;
use alloc::vec::Vec;

pub enum Head<'a> {
    Static(u32, &'a [u8; 40]),
    StaticGroup(Vec<Head<'a>>),
    Dynamic(u32, &'a [u8; 40]),
    DynamicGroup(Vec<Head<'a>>),
    Array(Vec<Head<'a>>),
}

extern "Rust" {
    fn append_raw(output: &mut Vec<[u8; 32]>, token: &[u8; 40]);
}

impl Head<'_> {
    #[inline(never)]
    pub fn append_head(&self, output: &mut Vec<[u8; 32]>, offset: u32) {
        match self {
            Self::Static(_, token) => unsafe { append_raw(output, token) },
            Self::StaticGroup(children) => {
                for child in children { child.append_head(output, 0); }
            }
            Self::Dynamic(..) | Self::DynamicGroup(..) | Self::Array(..) => {
                let mut word = [0; 32];
                word[28..].copy_from_slice(&offset.to_be_bytes());
                output.push(word);
            }
        }
    }
}
