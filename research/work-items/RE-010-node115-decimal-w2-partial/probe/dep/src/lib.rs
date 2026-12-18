//! ABI stand-ins only; no target code is executed or copied.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Dec16(pub [u32; 4]);

/// 112-byte, 16-byte-aligned result layout established by the matched w1 probe.
/// Extra payload variants keep automatic drop glue out of line; their semantics
/// are deliberately stand-ins, not recovered variants of the real error enum.
#[rustfmt::skip]
#[repr(u16)]
pub enum Err112 {
    V0([u8; 6]) = 0,
    V1([u128; 6]) = 1,
    V2(String, [u64; 9]) = 2,
    V3(Box<dyn std::error::Error + Send + Sync>, [u128; 5]) = 3,
    V4(String, [u64; 9]) = 4,
    V5(Box<dyn std::error::Error + Send + Sync>, [u128; 5]) = 5,
    V6(String, [u64; 9]) = 6,
    V7(Box<dyn std::error::Error + Send + Sync>, [u128; 5]) = 7,
    V8(String, [u64; 9]) = 8,
    V9(Box<dyn std::error::Error + Send + Sync>, [u128; 5]) = 9,
    V10(String, [u64; 9]) = 10,
    V11(Box<dyn std::error::Error + Send + Sync>, [u128; 5]) = 11,
    V12(String, [u64; 9]) = 12,
    V13(Box<dyn std::error::Error + Send + Sync>, [u128; 5]) = 13,
    V14(String, [u64; 9]) = 14,
    V15(Box<dyn std::error::Error + Send + Sync>, [u128; 5]) = 15,
    V16(String, [u64; 9]) = 16,
    V17(Box<dyn std::error::Error + Send + Sync>, [u128; 5]) = 17,
    V18(String, [u64; 9]) = 18,
    V19(Box<dyn std::error::Error + Send + Sync>, [u128; 5]) = 19,
    V20(String, [u64; 9]) = 20,
    V21(Box<dyn std::error::Error + Send + Sync>, [u128; 5]) = 21,
    V22(String, [u64; 9]) = 22,
    V23(Box<dyn std::error::Error + Send + Sync>, [u128; 5]) = 23,
    V24(String, [u64; 9]) = 24,
    V25(Box<dyn std::error::Error + Send + Sync>, [u128; 5]) = 25,
    V26(String, [u64; 9]) = 26,
    V27(Box<dyn std::error::Error + Send + Sync>, [u128; 5]) = 27,
    V28(String, [u64; 9]) = 28,
    V29(Box<dyn std::error::Error + Send + Sync>, [u128; 5]) = 29,
    V30(String, [u64; 9]) = 30,
    V31(Box<dyn std::error::Error + Send + Sync>, [u128; 5]) = 31,
    V173 = 173,
    V417(Box<dyn std::error::Error + Send + Sync>, [u128; 5]) = 417,
}

/// A second consumer keeps drop glue in the dependency codegen units.
pub fn succeeded(result: Result<(), Err112>) -> bool {
    result.is_ok()
}

#[inline(never)]
pub fn scale_core(dec: &Dec16, mode: u8, digits: u8) -> Result<u64, Err112> {
    std::hint::black_box((dec, mode, digits));
    Ok(std::hint::black_box(1))
}
