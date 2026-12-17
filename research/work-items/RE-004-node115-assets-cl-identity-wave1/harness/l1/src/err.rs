//! Node #115 `l1` error envelope model (0x70 B, 16-aligned, `u16` tag).
//!
//! Only the discriminant values and payload positions used by the compared
//! functions are observations; the filler variants give the enum the size,
//! alignment and heap-owning drop shape of the target type.

/// Last variant 0x1a1, so `Result<T, L1Err>::Ok` occupies the niche 0x1a2.
#[repr(u16)]
#[derive(Debug)]
pub(crate) enum L1Err {
    Pad([u128; 6]) = 0,
    Msg1(String) = 1,
    List2(Vec<String>) = 2,
    Dyn3(Box<dyn std::any::Any + Send>) = 3,
    Msg4(String) = 4,
    List5(Vec<String>) = 5,
    Dyn6(Box<dyn std::any::Any + Send>) = 6,
    /// Observed at `0x421a984`: tag 0x68 with an owned copy of the looked-up name.
    UnknownName(String) = 0x68,
    /// Observed at `0x25da14a`: tag 0x69, no payload.
    BadPx = 0x69,
    Msg(&'static str) = 0xee,
    UnknownPdi = 0x156,
    Last = 0x1a1,
}
