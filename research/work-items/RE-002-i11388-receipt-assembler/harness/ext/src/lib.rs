//! Stand-in for the error conversion node #115 reaches through GOT slot 0x64e2238
//! (RELATIVE to 0x5bdbf30). It lives in a separate crate so the probe's call is a
//! GOTPCREL field, as in the target. Only its ABI is modelled: a large error enum
//! passed by pointer and a 56-byte result returned through a hidden pointer.

/// Error enum whose unit variant 2 is written as a single tag byte (`movb $2`).
/// The 20-byte payload keeps the tag one byte wide. The real enum's size is not
/// established; any size from 72 to 168 bytes gave the same frame in our scan.
pub enum EthErr {
    Address([u8; 20]),
    Words([u64; 8]),
    InvalidSignature,
}

/// The 56-byte converted error, stored at +0x10 of the host's result.
pub struct Converted(pub [u64; 7]);

impl From<EthErr> for Converted {
    #[inline(never)]
    fn from(e: EthErr) -> Converted {
        from_eth(e)
    }
}

#[inline(always)]
pub fn from_eth(e: EthErr) -> Converted {
    match e {
        EthErr::Address(a) => Converted([a[0] as u64, 0, 0, 0, 0, 0, 1]),
        EthErr::Words(w) => Converted([w[0], 0, 0, 0, 0, 0, 2]),
        EthErr::InvalidSignature => Converted([0, 0, 0, 0, 0, 0, 3]),
    }
}
