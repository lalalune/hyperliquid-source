// Independently authored from #115 instruction observations. MIT.
#![allow(dead_code)]
#[repr(C)]
pub struct RawToken { pub tag: u64, pub payload: [u64; 4] }

// Rust representation is compiler-specific; replay verifies the observed fields.
pub enum Head {
    Static(u32, *const RawToken),
    StaticGroup(Vec<Head>),
    Dynamic(u32, *const RawToken),
    DynamicGroup(Vec<Head>),
    Array(Vec<Head>),
}
extern "Rust" { fn raw_words(out: &mut Vec<[u8;32]>, raw: *const RawToken); }

/// Valid initialized descriptors only. Raw leaves must remain readable for the call.
#[no_mangle]
#[inline(never)]
pub unsafe fn write_head(head: &Head, out: &mut Vec<[u8;32]>, offset: u32) {
    match head {
        Head::Static(_, raw) => raw_words(out, *raw),
        Head::StaticGroup(children) => {
            for child in children { write_head(child, out, 0); }
        }
        Head::Dynamic(..) | Head::DynamicGroup(..) | Head::Array(..) => {
            let mut word = [0;32];
            word[28..].copy_from_slice(&offset.to_be_bytes());
            out.push(word);
        }
    }
}
