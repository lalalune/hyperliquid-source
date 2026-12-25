//! Stand-in for the 38-variant transaction validation error whose Display is 115 0x5bd8880.
//! Only its layout matters to the outer probe: an 8-byte tag at offset 0 holding 0..=37,
//! 48 bytes, 16-byte aligned (u128 pair at +0x10 and +0x20).
#[derive(Debug, thiserror::Error)]
pub enum InvalidTx {
    #[error("inner variant 0: {0}")]
    V0(u64),
    #[error("inner variant 1: {0} {1}")]
    V1(u128, u128),
    #[error("inner variant 2")]
    V2,
    #[error("inner variant 3")]
    V3,
    #[error("inner variant 4")]
    V4,
    #[error("inner variant 5")]
    V5,
    #[error("inner variant 6")]
    V6,
    #[error("inner variant 7")]
    V7,
    #[error("inner variant 8")]
    V8,
    #[error("inner variant 9")]
    V9,
    #[error("inner variant 10")]
    V10,
    #[error("inner variant 11")]
    V11,
    #[error("inner variant 12")]
    V12,
    #[error("inner variant 13")]
    V13,
    #[error("inner variant 14")]
    V14,
    #[error("inner variant 15")]
    V15,
    #[error("inner variant 16")]
    V16,
    #[error("inner variant 17")]
    V17,
    #[error("inner variant 18")]
    V18,
    #[error("inner variant 19")]
    V19,
    #[error("inner variant 20")]
    V20,
    #[error("inner variant 21")]
    V21,
    #[error("inner variant 22")]
    V22,
    #[error("inner variant 23")]
    V23,
    #[error("inner variant 24")]
    V24,
    #[error("inner variant 25")]
    V25,
    #[error("inner variant 26")]
    V26,
    #[error("inner variant 27")]
    V27,
    #[error("inner variant 28")]
    V28,
    #[error("inner variant 29")]
    V29,
    #[error("inner variant 30")]
    V30,
    #[error("inner variant 31")]
    V31,
    #[error("inner variant 32")]
    V32,
    #[error("inner variant 33")]
    V33,
    #[error("inner variant 34")]
    V34,
    #[error("inner variant 35")]
    V35,
    #[error("inner variant 36")]
    V36,
    #[error("inner variant 37")]
    V37,
}
