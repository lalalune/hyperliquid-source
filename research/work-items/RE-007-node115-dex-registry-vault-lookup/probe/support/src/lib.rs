//! Stand-ins for definitions the node 115 dex_registry code imports from another crate (MIT).
#![forbid(unsafe_code)]

/// 0x70-byte error enum: 0x156 = unknown perp dex index (built eagerly by ok_or and dropped on success).
#[derive(Debug)]
#[repr(u16)]
pub enum L1Error {
    Pad([u128; 6]) = 0,
    Small(u16, u32) = 1,
    Missing([u8; 20]) = 7,
    UnknownPdi = 0x156,
    S1(String) = 2,
    S2(String, String) = 3,
    B1(Box<dyn core::any::Any>) = 0x3d,
    V1(Vec<String>) = 0x40,
    B2(Box<dyn core::any::Any>) = 0xf0,
    S3(String) = 0x100,
    Last = 0x1a1,
}
#[repr(C)]
pub struct Action {
    pub prefix: [u64; 4],
    pub first: Option<String>,
    pub second: Option<String>,
    pub key: [u8; 20],
    pub tail: [u8; 4],
}
pub struct Ch(pub [u64; 162]);
#[repr(C)]
pub struct Vault(pub [u64; 23]);
#[inline(never)]
// Opaque ownership boundary only. The callee itself receives no match credit.
pub fn modify(v: &mut Vault, mut a: Action, ctx: (&Ch, &u64, &u64)) -> Result<(), L1Error> {
    std::hint::black_box((v, &mut a, ctx));
    Ok(())
}
