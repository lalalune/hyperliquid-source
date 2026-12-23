// <(B256, Bytecode) as Debug>::fmt, the core tuple formatter with alloy-primitives'
// FixedBytes<32> Debug (const-hex) inlined for field 0 and a call to <&Bytecode as Debug>::fmt
// for field 1. Bytecode is a stand-in: only its address and size of the field offset (+0x20) matter here.
use alloy_primitives::B256;
use std::fmt;

pub struct Bytecode(pub u64, pub u64, pub u64);

impl fmt::Debug for Bytecode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Bytecode")?;
        fmt::Debug::fmt(&self.0, f)
    }
}

fn main() {
    // Build devices, not claims about the node: a second user keeps <&Bytecode as Debug>::fmt
    // out of line, and a variable-length const_hex::encode keeps this crate's copy of
    // encode_ssse3 from being specialised to length 32 (#115 passes esi = 0x20).
    let v: Vec<u8> = std::hint::black_box(vec![1u8, 2, 3]);
    std::hint::black_box(const_hex::encode(&v));
    std::hint::black_box(<&Bytecode as fmt::Debug>::fmt as *const ());
    let w: Vec<&Bytecode> = Vec::new();
    std::hint::black_box(format!("{:?}", std::hint::black_box(&w)));
    std::hint::black_box(<(B256, Bytecode) as fmt::Debug>::fmt as *const ());
}
