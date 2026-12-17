//! Complete size projections of #115 ELF VAs 0x169e650 and 0x169e6d0.
//! These are normalized word classes, not raw token discriminants or a wire ABI.
extern crate alloc;
use alloc::vec::Vec;

/// Semantic representation of the five normalized encoder classes. Native
/// pointers and token ownership are deliberately not exposed by this value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WordLayout {
    Static(u32),
    StaticGroup(Vec<Self>),
    Dynamic(u32),
    DynamicGroup(Vec<Self>),
    Array(Vec<Self>),
}

impl WordLayout {
    /// Bytes occupied in the containing head. Dynamic classes occupy one
    /// offset word without evaluating their children. Panics on u32 overflow.
    #[inline(never)]
    pub fn head_bytes(&self) -> u32 {
        match self {
            Self::Static(words) => words
                .checked_mul(32)
                .expect("bridge head multiplication overflow"),
            Self::StaticGroup(children) => children.iter().fold(0u32, |total, child| {
                total
                    .checked_add(child.head_bytes())
                    .expect("bridge head addition overflow")
            }),
            Self::Dynamic(_) | Self::DynamicGroup(_) | Self::Array(_) => 32,
        }
    }

    /// Bytes appended after the containing head. Static classes return zero
    /// without evaluating children. Arrays prepend one length word; dynamic
    /// groups do not. Each addition is checked in native evaluation order.
    #[inline(never)]
    pub fn tail_bytes(&self) -> u32 {
        let (children, initial) = match self {
            Self::Static(_) | Self::StaticGroup(_) => return 0,
            Self::Dynamic(words) => {
                return words
                    .checked_mul(32)
                    .expect("bridge tail multiplication overflow")
            }
            Self::DynamicGroup(children) => (children, 0u32),
            Self::Array(children) => (children, 32u32),
        };
        children.iter().fold(initial, |total, child| {
            let with_head = total
                .checked_add(child.head_bytes())
                .expect("bridge tail head addition overflow");
            with_head
                .checked_add(child.tail_bytes())
                .expect("bridge tail addition overflow")
        })
    }
}
