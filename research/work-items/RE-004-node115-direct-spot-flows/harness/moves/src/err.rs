#![forbid(unsafe_code)]
//! Shared node #115 `l1` error envelope (0x70 B, 16-aligned, `u16` tag).
//!
//! Independently authored layout model matching the observed node #115 error
//! enum size (`0x70` B), alignment (16), `Ok` niche (`0x1a2`), and variant
//! discriminant (`0xfa`). No explicit `Drop` impl so the drop glue is a
//! locally instantiated `drop_in_place` shim matching the target.

#[repr(u16)]
#[derive(Debug)]
pub enum L1Err {
    Pad([u128; 6]) = 0,
    Msg1(String) = 1,
    List2(Vec<String>) = 2,
    Dyn3(Box<dyn std::any::Any + Send>) = 3,
    Msg4(String) = 4,
    List5(Vec<String>) = 5,
    Dyn6(Box<dyn std::any::Any + Send>) = 6,
    Msg7(String) = 7,
    List8(Vec<String>) = 8,
    Dyn9(Box<dyn std::any::Any + Send>) = 9,
    Msg10(String) = 10,
    List11(Vec<String>) = 11,
    Dyn12(Box<dyn std::any::Any + Send>) = 12,
    Msg13(String) = 13,
    List14(Vec<String>) = 14,
    Dyn15(Box<dyn std::any::Any + Send>) = 15,
    Msg16(String) = 16,
    List17(Vec<String>) = 17,
    Dyn18(Box<dyn std::any::Any + Send>) = 18,
    Msg19(String) = 19,
    List20(Vec<String>) = 20,
    Dyn21(Box<dyn std::any::Any + Send>) = 21,
    Msg22(String) = 22,
    List23(Vec<String>) = 23,
    Dyn24(Box<dyn std::any::Any + Send>) = 24,
    UnknownAssetName(String) = 0x68,
    BadPx = 0x69,
    BadPxText = 0xad,
    UnknownTokenId = 0xfa,
    NotEnough = 0x5d,
    BadAddress = 0xbb,
    TooLarge = 0xca,
    SameUser = 0xed,
    ZeroAmount = 0x32,
    Balance(String, Vec<(usize, u64)>) = 0x105,
    NoDex = 0x156,
    SystemUser = 0x15f,
    Last = 0x1a1,
}

#[inline(never)]
pub fn drop_err_aux(e: L1Err) {
    drop(e);
}

#[inline(never)]
pub fn anchor() {
    std::hint::black_box(drop_err_aux as fn(L1Err));
}
