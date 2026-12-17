//! Layout carriers and opaque out-of-crate callees for the node #115 dex-registry identity harness.
//!
//! Only the offsets, sizes and discriminants named in the field comments are observations from
//! node #115 (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301); padding
//! and filler variants only give each carrier the size, alignment and drop shape of the target type.
#![forbid(unsafe_code)]

/// L1 error envelope: 0x70 bytes, 16-byte aligned, `u16` discriminant at +0, payload at +8.
/// The last discriminant is 0x1a1, so `Result<T, L1Err>::Ok` occupies the niche value 0x1a2.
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
    /// Observed discriminant 0xf0: an owned message `String` at +8.
    Msg(String) = 0xf0,
    /// Observed discriminant 0x156: unknown perp DEX index or name.
    UnknownPdi = 0x156,
    Last = 0x1a1,
}

/// HIP-3 schema record reached through `Clearinghouse` +0x4a0.
#[repr(C)]
pub struct Hip3Schema {
    /// +0x00: DEX short name.
    pub name: String,
    _pad0: [u8; 0x70 - 0x18],
    /// +0x70: 20-byte deployer address.
    pub deployer: [u8; 20],
}

/// One clearinghouse row: 0x510 bytes.
#[repr(C)]
pub struct Clearinghouse {
    _pad00: [u8; 0x50],
    /// +0x50: perp DEX index.
    pub pdi: usize,
    _pad0: [u8; 0x378 - 0x58],
    /// +0x378: `i64::MIN` marks a row without HIP-3 state (niche of an optional record).
    pub kind_niche: i64,
    _pad1: [u8; 0x468 - 0x380],
    /// +0x468: state byte; the value 3 is skipped by the deployer scan.
    pub state: u8,
    _pad2: [u8; 0x4a0 - 0x469],
    /// +0x4a0: boxed HIP-3 schema.
    pub schema: Box<Hip3Schema>,
    _pad3: [u8; 0x510 - 0x4a8],
}

impl Clearinghouse {
    /// Deployer of a live HIP-3 DEX row, if any.
    #[inline]
    pub fn deployer(&self) -> Option<[u8; 20]> {
        if 0i64.overflowing_sub(self.kind_niche).1 {
            return None;
        }
        if self.state == 3 {
            return None;
        }
        Some(self.schema.deployer)
    }
}

#[repr(C)]
pub struct Clearinghouses(pub Vec<Clearinghouse>);

/// Initializer of the 24-byte lazily initialized value forced at node #115 `0x446b223`
/// (static `0x64f01c0`, `Once` state at +0x18). Its contents are not used by the compared code.
#[inline(never)]
pub fn lazy_init() -> Vec<u8> {
    core::hint::black_box(Vec::new())
}
