#![no_std]

//! Bounded `Spot`/`Mark`/`ExternalPerp` name codec from the node #115 packet.
//!
//! This models exact name visitors and the serializer's observed tag dispatch.
//! It does not model serde errors or vector allocation behavior.

extern crate alloc;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpotMarkKind {
    Spot,
    Mark,
    ExternalPerp,
}

impl SpotMarkKind {
    pub const ALL: [Self; 3] = [Self::Spot, Self::Mark, Self::ExternalPerp];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Spot => "Spot",
            Self::Mark => "Mark",
            Self::ExternalPerp => "ExternalPerp",
        }
    }

    /// Return the declaration-order tag for this enum variant.
    pub const fn tag(self) -> u8 {
        match self {
            Self::Spot => 0,
            Self::Mark => 1,
            Self::ExternalPerp => 2,
        }
    }

    /// Model the serializer's observed two-compare chain: every byte other
    /// than 0 and 1 selects the `ExternalPerp` arm.
    pub const fn from_serializer_tag(tag: u8) -> Self {
        match tag {
            0 => Self::Spot,
            1 => Self::Mark,
            _ => Self::ExternalPerp,
        }
    }

    /// Decode an exact, case-sensitive wire name.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "Spot" => Some(Self::Spot),
            "Mark" => Some(Self::Mark),
            "ExternalPerp" => Some(Self::ExternalPerp),
            _ => None,
        }
    }

    /// Tagged visitor success word observed in the target.
    pub const fn tagged_result_word(self) -> u64 {
        0x09 | ((self.tag() as u64) << 8)
    }

    /// Append the observed MessagePack fixstr bytes.
    pub fn append_msgpack_fixstr(self, output: &mut alloc::vec::Vec<u8>) {
        let bytes = self.name().as_bytes();
        output.push(0xa0 | bytes.len() as u8);
        output.extend_from_slice(bytes);
    }
}

/// Successful MessagePack writes at the three callers in RE-015-spot-mark-callers-115.
/// The outer byte selects the payload interpretation of the following byte.
/// The integer at offset eight is read only for the pair arm.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PriceKey {
    Pair(u64, SpotMarkKind),
    NativePx,
    UsdtUsdcPx,
}

impl PriceKey {
    /// Model serializer dispatch, including fallthroughs. This does not validate wire input.
    pub const fn from_serializer_fields(outer: u8, inner: u8, number: u64) -> Self {
        match (outer, inner) {
            (1, tag) => Self::Pair(number, SpotMarkKind::from_serializer_tag(tag)),
            (_, 1) => Self::NativePx,
            _ => Self::UsdtUsdcPx,
        }
    }

    pub fn append_msgpack(self, output: &mut alloc::vec::Vec<u8>) {
        output.extend_from_slice(&[0x81, 0xa1]);
        match self {
            Self::Pair(number, kind) => {
                output.extend_from_slice(&[b'p', 0x92]);
                match number {
                    0..=127 => output.push(number as u8),
                    128..=255 => output.extend_from_slice(&[0xcc, number as u8]),
                    256..=65535 => {
                        output.push(0xcd);
                        output.extend_from_slice(&(number as u16).to_be_bytes());
                    }
                    65536..=0xffff_ffff => {
                        output.push(0xce);
                        output.extend_from_slice(&(number as u32).to_be_bytes());
                    }
                    _ => {
                        output.push(0xcf);
                        output.extend_from_slice(&number.to_be_bytes());
                    }
                }
                kind.append_msgpack_fixstr(output);
            }
            Self::NativePx => output.extend_from_slice(b"s\xa8nativePx"),
            Self::UsdtUsdcPx => output.extend_from_slice(b"s\xaausdtUsdcPx"),
        }
    }
}
