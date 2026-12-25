#![forbid(unsafe_code)]
#![deny(warnings)]

//! Supporting event/time types shared with the TWAP add harness.
//!
//! Instantiating `Vec<BufferedMutation<PAD>>::push` in this dependency crate causes
//! `rustc 1.95.0` share-generics to emit `alloc::raw_vec::RawVec::grow_one` as a
//! `R_X86_64_GOTPCREL` call in the downstream crate, matching Node #115.

use chrono::NaiveDateTime;

/// 20-byte account address.
pub type User = [u8; 20];

/// Block timestamp wrapping `chrono::NaiveDateTime` (12 bytes, 4-byte aligned).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Time(pub NaiveDateTime);

impl Time {
    #[inline(always)]
    pub fn to_unix_millis(&self) -> u64 {
        self.0.and_utc().timestamp_millis().max(0) as u64
    }
}

/// 0x78-byte display record of a running TWAP (`FTwapState`).
#[derive(Debug, PartialEq, Eq)]
pub struct FTwapState {
    pub coin: String,
    pub words: [u64; 9],
    pub user: User,
    pub flags: [bool; 3],
}

/// TWAP lifecycle status (0x18 bytes; niche-encoded in `Error(String)` capacity).
#[derive(Debug, PartialEq, Eq)]
pub enum TwapStatus {
    Activated,
    Terminated,
    Finished,
    Error(String),
    WaitingForTrigger,
}

/// 64-bit discriminant niche carrier for `BufferedMutation` (models the node's
/// 8-byte tag value `4` at offset +0x00 while preserving Rust field layout in
/// `BufferedMutation::TwapStatus`).
#[repr(u64)]
#[derive(Debug, PartialEq, Eq)]
pub enum NicheTag {
    Low = 5,
    High = 100,
}

/// Stand-in payload sizing `BufferedMutation` to 0x2b8 B (perp, `PAD = 86`) and
/// 0x2c8 B (spot, `PAD = 88`).
pub struct BigPayload<const PAD: usize>(pub NicheTag, pub [u64; PAD]);

/// Buffered mutation stream event; variant `TwapStatus` carries tag `4` at +0x00,
/// `state` at +0x08, `status` at +0x80, `twap_id` at +0x98, `time` at +0xa0,
/// and `user` at +0xac.
pub enum BufferedMutation<const PAD: usize> {
    Text(String),
    Texts(Vec<String>),
    Boxed(Box<dyn std::any::Any>),
    Other(String),
    TwapStatus {
        user: User,
        state: FTwapState,
        status: TwapStatus,
        twap_id: u64,
        time: Time,
    },
    Big(BigPayload<PAD>),
}

#[inline(never)]
pub fn push_perp(v: &mut Vec<BufferedMutation<86>>, x: BufferedMutation<86>) {
    v.push(x);
}

#[inline(never)]
pub fn push_spot(v: &mut Vec<BufferedMutation<88>>, x: BufferedMutation<88>) {
    v.push(x);
}
