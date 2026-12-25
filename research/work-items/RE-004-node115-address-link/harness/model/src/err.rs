//! Shared node #115 `l1` error envelope (0x70 B, 16-aligned, `u16` tag).
//!
//! The node's error enum has >0x1a2 variants, many owning heap data, so its
//! drop glue is a large out-of-line function that may unwind. The payload
//! variants below model that shape (no explicit `Drop` impl: the glue is a
//! locally instantiated `drop_in_place` shim, as in the target).

/// A quantity with its token, the payload of two variants.
#[derive(Debug)]
pub struct Amount { pub value: u64, pub token: u64, pub flag: bool }

/// `UnknownPdi` = 0x156, last variant 0x1a1 (so `Result<(), L1Err>::Ok` = 0x1a2 niche).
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
    Msg(&'static str) = 0xee,
    InsufficientBalance = 0x34,
    NothingToMove = 0x5e,
    NothingToMove2 = 0x5f,
    NotLimit = 0x62,
    NotionalTooLarge = 0x6d,
    ZeroPx = 0xad,
    Rejected = 0x155,
    NoMarkPx(u32) = 0x196,
    UnknownPdi = 0x156,
    Reject { reason: u8, info: u32 } = 0xc9,
    E18e(Amount) = 0x18e,
    E18f(Amount) = 0x18f,
    E101 = 0x101,
    E166 = 0x166,
    E167 = 0x167,
    E168 = 0x168,
    E169 = 0x169,
    E197 = 0x197,
    E198 = 0x198,
    Last = 0x1a1,
}

