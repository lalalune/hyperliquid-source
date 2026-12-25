//! Scalar path through the thirteen #115 callers. See RE-005-node115-part-action-wire-07-proof.
use super::{decode, Copy, Decoded, ResultValue};

/// A dispatcher and its caller-specific error for an absent wire marker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caller {
    copy: Copy,
    marker_eof: u64,
}

impl Caller {
    /// Select by #115 ELF virtual address. Several callers share a dispatcher
    /// but have distinct static errors before reaching it.
    pub const fn from_entry(entry: u64) -> Option<Self> {
        let copy = match entry {
            0x14b3080 => Copy::N1,
            0x1af3b70 | 0x328bc70 | 0x48cccb0 => Copy::N2,
            0x195c140 | 0x3098250 | 0x4a3c450 => Copy::N3,
            0x1bfca70 | 0x3149050 | 0x48e7970 => Copy::N4,
            0x1c2d2c0 | 0x3343980 | 0x49d1140 => Copy::N5,
            _ => return None,
        };
        let marker_eof = match entry {
            0x1af3b70 | 0x195c140 | 0x1bfca70 | 0x1c2d2c0 => 0x641ccb0,
            0x48cccb0 | 0x4a3c450 | 0x48e7970 | 0x49d1140 => 0x6497718,
            _ => copy.eof_error_address(),
        };
        Some(Self { copy, marker_eof })
    }

    /// Decode a scalar identifier prefix. Supply a previously consumed marker
    /// as its original wire byte, with input starting just after it. Otherwise
    /// the first input byte is the marker. Consumption counts only input bytes.
    /// None leaves the original arguments available for nonnumeric dispatch
    /// (including the reserved byte 0xc1).
    pub fn decode_scalar(self, peeked: Option<u8>, input: &[u8]) -> Option<Decoded> {
        let (byte, payload) = match (peeked, input) {
            (Some(byte), _) => (byte, input),
            (None, [byte, rest @ ..]) => (*byte, rest),
            (None, []) => {
                return Some(Decoded {
                    value: ResultValue::UnexpectedEof {
                        error_address: self.marker_eof,
                    },
                    consumed: 0,
                });
            }
        };
        let marker = match byte {
            0..=0x7f => 0,
            0xe0..=0xff => 0xe0,
            0xc0 | 0xc2 | 0xc3 | 0xca..=0xd3 => byte,
            _ => return None,
        };
        let mut result = decode(self.copy, marker, byte, payload);
        result.consumed += usize::from(peeked.is_none());
        Some(result)
    }
}
