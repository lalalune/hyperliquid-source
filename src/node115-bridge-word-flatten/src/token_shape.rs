//! Shape projection of #115 token normalization at ELF VA 0x169dcc0.
//! Lengths describe tokens; they never authorize memory reads or allocation.
//! The enum is a safe semantic API, not the captured 40-byte token ABI.
use alloc::vec::Vec;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TokenShape {
    Address,
    FixedBytes(u64),
    Bytes(u64),
    Int,
    Uint,
    Bool,
    String(u64),
    FixedArray(Vec<Self>),
    Array(Vec<Self>),
    Tuple(Vec<Self>),
}

/// The five normalized classes consumed by the head/tail writer. Child order
/// is preserved. Scalar payloads and borrowed native pointers are not copied.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NormalizedShape {
    Static(u32),
    StaticGroup(Vec<Self>),
    Dynamic(u32),
    DynamicGroup(Vec<Self>),
    Array(Vec<Self>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NormalizeError {
    LengthRoundingOverflow,
    DynamicWordCountOverflow,
}

impl TokenShape {
    /// Full recursive predicate of 0x169da90 / 0x169db30 for valid tokens.
    /// Empty fixed arrays and tuples are static; an empty variable array is
    /// still dynamic. Fixed byte strings remain static regardless of length.
    #[inline(never)]
    pub fn is_dynamic(&self) -> bool {
        match self {
            Self::Bytes(_) | Self::String(_) | Self::Array(_) => true,
            Self::FixedArray(children) | Self::Tuple(children) => {
                children.iter().any(Self::is_dynamic)
            }
            _ => false,
        }
    }

    /// Normalize all children before selecting a group class, matching native
    /// evaluation order. Native panic paths become explicit errors. The native
    /// u64 rounded length is truncated to u32 BEFORE the dynamic +1 check.
    #[inline(never)]
    pub fn normalize(&self) -> Result<NormalizedShape, NormalizeError> {
        use NormalizeError::*;
        use NormalizedShape as N;
        match self {
            Self::Address | Self::Int | Self::Uint | Self::Bool => Ok(N::Static(1)),
            Self::FixedBytes(len) | Self::Bytes(len) | Self::String(len) => {
                let words = (len.checked_add(31).ok_or(LengthRoundingOverflow)? >> 5) as u32;
                if matches!(self, Self::FixedBytes(_)) {
                    Ok(N::Static(words))
                } else {
                    Ok(N::Dynamic(
                        words.checked_add(1).ok_or(DynamicWordCountOverflow)?,
                    ))
                }
            }
            Self::FixedArray(children) | Self::Array(children) | Self::Tuple(children) => {
                let normalized = children
                    .iter()
                    .map(Self::normalize)
                    .collect::<Result<Vec<_>, _>>()?;
                if matches!(self, Self::Array(_)) {
                    Ok(N::Array(normalized))
                } else if children.iter().any(Self::is_dynamic) {
                    Ok(N::DynamicGroup(normalized))
                } else {
                    Ok(N::StaticGroup(normalized))
                }
            }
        }
    }
}
