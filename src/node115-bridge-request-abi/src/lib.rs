//! Independently authored encoder for the selected node #115 tag-5 bridge
//! request tuple layout. It does not implement signing or hashing.
#![no_std]
#![forbid(unsafe_code)]

pub const REQUEST_LABEL: &[u8; 17] = b"requestWithdrawal";
pub const ENCODED_LEN: usize = 224;
pub const DYNAMIC_OFFSET: u32 = 160;

/// First excluded unsigned word in the #115 caller at ELF VA 0x44d7210.
pub const WITHDRAWAL_LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;

/// Initialized fields of the early return. No native padding is exposed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WithdrawalRejection {
    pub tag: u16,
    pub scalar0: u64,
}

/// Project a copied, initialized 128-byte caller snapshot (R8) onto the
/// tag-5 ABI path. Bytes 16..88 are unrelated to this encoding. This is
/// an internal memory layout, not a network parser or authorization check.
pub fn encode_withdrawal_from_caller(
    input: &[u8; 128],
) -> Result<[u8; ENCODED_LEN], WithdrawalRejection> {
    let keys = WithdrawalKeys::from_caller(input)?;
    Ok(encode_request_withdrawal(
        &keys.outer.address,
        &keys.nested.address,
        keys.nested.word,
        keys.outer.word,
    ))
}

/// Both tree searches compare the address first, then the unsigned word.
/// The declaration order gives that ordering, not the native memory layout.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct WithdrawalKey {
    pub address: [u8; 20],
    pub word: u64,
}

impl WithdrawalKey {
    /// Only the initialized part of a 32-byte native key slot.
    pub fn native_prefix(&self) -> [u8; 28] {
        let mut bytes = [0; 28];
        bytes[..8].copy_from_slice(&self.word.to_le_bytes());
        bytes[8..].copy_from_slice(&self.address);
        bytes
    }
}

/// Inputs to the outer and nested lookups on the selected continuation.
/// Constructing these fields does not imply that later checks succeeded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WithdrawalKeys {
    pub outer: WithdrawalKey,
    pub nested: WithdrawalKey,
}

impl WithdrawalKeys {
    pub fn from_caller(input: &[u8; 128]) -> Result<Self, WithdrawalRejection> {
        let scalar0 = u64::from_le_bytes(input[..8].try_into().unwrap());
        if scalar0 >= WITHDRAWAL_LIMIT {
            return Err(WithdrawalRejection {
                tag: 0x154,
                scalar0,
            });
        }
        Ok(Self {
            outer: WithdrawalKey {
                address: input[88..108].try_into().unwrap(),
                word: u64::from_le_bytes(input[8..16].try_into().unwrap()),
            },
            nested: WithdrawalKey {
                address: input[108..128].try_into().unwrap(),
                word: scalar0,
            },
        })
    }
}

/// Encode the observed five-token request shape as seven 32-byte ABI words.
///
/// The 20-byte and 64-bit input widths match the selected native token
/// producers. Their public argument names are intentionally left unresolved.
pub fn encode_request_withdrawal(
    address0: &[u8; 20],
    address1: &[u8; 20],
    scalar0: u64,
    scalar1: u64,
) -> [u8; ENCODED_LEN] {
    let mut out = [0u8; ENCODED_LEN];

    // Five 32-byte head words precede the dynamic string tail.
    out[28..32].copy_from_slice(&DYNAMIC_OFFSET.to_be_bytes());

    // The type-0 paths write twelve zero bytes followed by twenty source bytes.
    out[32 + 12..64].copy_from_slice(address0);
    out[64 + 12..96].copy_from_slice(address1);

    // The type-4 paths byte-swap the populated source qword into the low 8
    // bytes of the 32-byte word; the other 24 bytes are zero.
    out[120..128].copy_from_slice(&scalar0.to_be_bytes());
    out[152..160].copy_from_slice(&scalar1.to_be_bytes());

    // The type-6 path appends a length word followed by the string and zero pad.
    out[188..192].copy_from_slice(&(REQUEST_LABEL.len() as u32).to_be_bytes());
    out[192..209].copy_from_slice(REQUEST_LABEL);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_head_and_dynamic_tail_offsets() {
        let a = [0x11; 20];
        let b = [0x22; 20];
        let out = encode_request_withdrawal(&a, &b, 0x0102_0304_0506_0708, 0x1112_1314_1516_1718);

        assert_eq!(out.len(), 224);
        assert_eq!(&out[28..32], &160u32.to_be_bytes());
        assert_eq!(&out[32..44], &[0; 12]);
        assert_eq!(&out[44..64], &a);
        assert_eq!(&out[64..76], &[0; 12]);
        assert_eq!(&out[76..96], &b);
        assert_eq!(&out[96..120], &[0; 24]);
        assert_eq!(&out[120..128], &0x0102_0304_0506_0708u64.to_be_bytes());
        assert_eq!(&out[128..152], &[0; 24]);
        assert_eq!(&out[152..160], &0x1112_1314_1516_1718u64.to_be_bytes());
        assert_eq!(&out[160..188], &[0; 28]);
        assert_eq!(&out[188..192], &17u32.to_be_bytes());
        assert_eq!(&out[192..209], REQUEST_LABEL);
        assert_eq!(&out[209..224], &[0; 15]);
    }

    #[test]
    fn every_fixed_input_byte_lands_at_its_observed_word_offset() {
        for i in 0..20 {
            let mut a = [0; 20];
            a[i] = 0x80;
            let out = encode_request_withdrawal(&a, &[0; 20], 0, 0);
            assert_eq!(out[44 + i], 0x80);
            assert_eq!(out.iter().filter(|byte| **byte == 0x80).count(), 1);

            let mut b = [0; 20];
            b[i] = 0x80;
            let out = encode_request_withdrawal(&[0; 20], &b, 0, 0);
            assert_eq!(out[76 + i], 0x80);
            assert_eq!(out.iter().filter(|byte| **byte == 0x80).count(), 1);
        }
    }

    #[test]
    fn scalar_bytes_are_big_endian_and_do_not_overlap_adjacent_fields() {
        let out = encode_request_withdrawal(&[0; 20], &[0; 20], u64::MAX, 1);
        assert_eq!(&out[120..128], &[0xff; 8]);
        assert_eq!(&out[152..160], &[0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(&out[128..152], &[0; 24]);
    }

    #[test]
    fn zero_inputs_preserve_the_literal_tail() {
        let out = encode_request_withdrawal(&[0; 20], &[0; 20], 0, 0);
        assert_eq!(&out[192..209], b"requestWithdrawal");
        assert_eq!(&out[209..], &[0; 15]);
    }
}

mod reply;
pub use reply::withdrawal_reply;

mod handoff;
pub use handoff::{prepare_withdrawal, SelectionUpdate, WithdrawalInputs};

mod slots;
pub use slots::{RingUpdate, SlotProbe, WithdrawalStore};

mod ring;
pub use ring::{withdrawal_position, WithdrawalRow};

mod quorum;
pub use quorum::WithdrawalWeights;

mod stake;
pub use stake::{WithdrawalHistory, WithdrawalRoster, WithdrawalStakes, WithdrawalValidators};

mod registry;
pub use registry::ContractRegistry;
mod tracker;
pub use tracker::{TrackResult, WithdrawalGroup, WithdrawalSelection, WithdrawalTracker};

mod pair;
pub use pair::{nested_position, outer_position, NativeWithdrawalKey, NestedRing, OuterRing};

impl From<WithdrawalKey> for NativeWithdrawalKey {
    fn from(key: WithdrawalKey) -> Self {
        Self {
            word: key.word,
            address: key.address,
        }
    }
}

impl WithdrawalKeys {
    /// Ring/ring branch of the wrapper's paired membership test.
    /// Resolve the nested ring by logical outer index only after a hit.
    pub fn ring_positions<'a>(
        &self,
        outer: &OuterRing,
        nested: impl FnOnce(usize) -> &'a NestedRing,
    ) -> Option<(usize, usize)> {
        let i = outer_position(outer, &self.outer.into()).ok()?;
        let j = nested_position(nested(i), &self.nested.into()).ok()?;
        Some((i, j))
    }
}

pub mod word_layout;

pub mod invalidation;

/// Which aggregate addition reaches the encoder overflow call at 0x169e50c.
/// These are diagnostics for a detached layout, not wire errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapacityOverflow {
    Head,
    Tail,
    Total,
}

/// Initial word slots reserved by the common request encoder at 0x169e350.
/// The sum of byte projections is used directly as a count of 32-byte slots.
/// Individual descriptor overflows still panic in the recursive projections.
pub fn encoder_word_capacity(layouts: &[word_layout::WordLayout]) -> Result<u32, CapacityOverflow> {
    let (mut head, mut tail) = (0u32, 0u32);
    for layout in layouts {
        head = head
            .checked_add(layout.head_bytes())
            .ok_or(CapacityOverflow::Head)?;
        tail = tail
            .checked_add(layout.tail_bytes())
            .ok_or(CapacityOverflow::Tail)?;
    }
    head.checked_add(tail).ok_or(CapacityOverflow::Total)
}

/// Length and class projection of the 40-byte records consumed by the
/// request encoder. This is an internal descriptor tree, not a wire parser.
pub mod normalization {
    extern crate alloc;
    use super::word_layout::WordLayout;
    use alloc::vec::Vec;

    /// Only tags 1, 2 and 6 read byte_len. Tags 7 through 9 instead use
    /// the child slice length and require initialized child descriptors.
    #[derive(Debug)]
    pub struct Token {
        pub tag: u8,
        pub byte_len: u64,
        pub children: Vec<Token>,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Error {
        /// Outside the ten-entry dispatch table. Local guard only.
        UnsupportedTag,
        FixedPadding,
        DynamicPadding,
        LengthWord,
    }

    impl Token {
        /// Project ELF VA 0x169dcc0 onto the input of encoder_word_capacity.
        /// Assumes allocatable trees. The native length is narrowed *after*
        /// rounding and *before* adding the dynamic length word.
        pub fn layout(&self) -> Result<WordLayout, Error> {
            normalize(
                self.tag,
                self.byte_len,
                self.children.iter().map(Self::layout),
            )
        }
    }

    // The encoder can project payload-bearing values directly. Materializing
    // a second tree of 40-byte input records adds allocations absent at 0x169c190.
    pub(super) fn normalize(
        tag: u8,
        byte_len: u64,
        nodes: impl ExactSizeIterator<Item = Result<WordLayout, Error>>,
    ) -> Result<WordLayout, Error> {
        use WordLayout::*;
        match tag {
            0 | 3..=5 => Ok(Static(1)),
            1 | 2 | 6 => {
                let fixed = tag == 1;
                let padding = if fixed {
                    Error::FixedPadding
                } else {
                    Error::DynamicPadding
                };
                let words = (byte_len.checked_add(31).ok_or(padding)? >> 5) as u32;
                if fixed {
                    Ok(Static(words))
                } else {
                    Ok(Dynamic(words.checked_add(1).ok_or(Error::LengthWord)?))
                }
            }
            7..=9 => {
                // #115 releases exactly one 32-byte layout slot per child.
                // Fallible iterator collection can reserve extra slots.
                let mut children = Vec::with_capacity(nodes.len());
                for child in nodes {
                    children.push(child?);
                }
                // The two group predicates at 0x169da90 and 0x169db30
                // agree on valid tags. Reuse the converted child classes.
                if tag == 8 {
                    Ok(Array(children))
                } else if children
                    .iter()
                    .any(|c| matches!(c, Dynamic(_) | DynamicGroup(_) | Array(_)))
                {
                    Ok(DynamicGroup(children))
                } else {
                    Ok(StaticGroup(children))
                }
            }
            _ => Err(Error::UnsupportedTag),
        }
    }
}

pub mod words;
