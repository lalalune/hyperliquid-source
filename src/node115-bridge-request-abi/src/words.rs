//! Payload emission for the #115 request encoder (ELF VA 0x169df80).
extern crate alloc;
use alloc::vec::Vec;

/// Native leaf payloads in tag order. Integer bytes are least significant first.
#[derive(Debug, Clone, Copy)]
pub enum Leaf<'a> {
    Address([u8; 20]),
    Fixed(&'a [u8]),
    Bytes(&'a [u8]),
    Signed([u8; 32]),
    Unsigned([u8; 32]),
    Flag(u8),
    Text(&'a [u8]),
}

fn number(value: u32) -> [u8; 32] {
    let mut word = [0; 32];
    word[28..].copy_from_slice(&value.to_be_bytes());
    word
}

impl Leaf<'_> {
    /// Append a static value or dynamic tail. The containing head owns offsets.
    /// Assumes the length checks in normalization and sizing already passed.
    pub fn append(self, out: &mut Vec<[u8; 32]>) {
        match self {
            Self::Address(bytes) => {
                let mut word = [0; 32];
                word[12..].copy_from_slice(&bytes);
                out.push(word);
            }
            Self::Signed(mut bytes) | Self::Unsigned(mut bytes) => {
                bytes.reverse();
                out.push(bytes);
            }
            Self::Flag(byte) => out.push(number(byte.into())),
            Self::Fixed(bytes) | Self::Bytes(bytes) | Self::Text(bytes) => {
                if !matches!(self, Self::Fixed(_)) {
                    out.push(number(bytes.len() as u32));
                }
                for chunk in bytes.chunks(32) {
                    let mut word = [0; 32];
                    word[..chunk.len()].copy_from_slice(chunk);
                    out.push(word);
                }
            }
        }
    }
}

use super::{encoder_word_capacity, normalization, word_layout::WordLayout, CapacityOverflow};

/// Payload-bearing counterparts of the normalized input tags.
#[derive(Debug)]
pub enum Value<'a> {
    Scalar(Leaf<'a>),
    FixedArray(Vec<Self>),
    Array(Vec<Self>),
    Tuple(Vec<Self>),
}

impl Value<'_> {
    fn descriptor(&self) -> normalization::Token {
        use Leaf::*;
        let (tag, len) = match self {
            Self::Scalar(Address(_)) => (0, 0),
            Self::Scalar(Fixed(b)) => (1, b.len()),
            Self::Scalar(Bytes(b)) => (2, b.len()),
            Self::Scalar(Signed(_)) => (3, 0),
            Self::Scalar(Unsigned(_)) => (4, 0),
            Self::Scalar(Flag(_)) => (5, 0),
            Self::Scalar(Text(b)) => (6, b.len()),
            Self::FixedArray(_) => (7, 0),
            Self::Array(_) => (8, 0),
            Self::Tuple(_) => (9, 0),
        };
        normalization::Token {
            tag,
            byte_len: len as u64,
            children: self.children().iter().map(Self::descriptor).collect(),
        }
    }

    fn children(&self) -> &[Self] {
        match self {
            Self::Scalar(_) => &[],
            Self::FixedArray(v) | Self::Array(v) | Self::Tuple(v) => v,
        }
    }

    fn head(&self, layout: &WordLayout, offset: u32, out: &mut Vec<[u8; 32]>) {
        match (self, layout) {
            (Self::Scalar(leaf), WordLayout::Static(_)) => leaf.append(out),
            (_, WordLayout::StaticGroup(group)) => {
                for (child, class) in self.children().iter().zip(group) {
                    child.head(class, 0, out);
                }
            }
            _ => out.push(number(offset)),
        }
    }
}

/// ELF VA 0x169e1d0. Offsets restart at each sequence, after any array count.
fn sequence(values: &[Value<'_>], layouts: &[WordLayout], out: &mut Vec<[u8; 32]>) {
    let mut offset = layouts.iter().fold(0u32, |n, layout| {
        n.checked_add(layout.head_bytes())
            .expect("sequence head overflow")
    });
    for (value, layout) in values.iter().zip(layouts) {
        value.head(layout, offset, out);
        offset = offset
            .checked_add(layout.tail_bytes())
            .expect("sequence tail overflow");
    }
    for (value, layout) in values.iter().zip(layouts) {
        match (value, layout) {
            (Value::Scalar(leaf), WordLayout::Dynamic(_)) => leaf.append(out),
            (_, WordLayout::Array(group) | WordLayout::DynamicGroup(group)) => {
                if matches!(layout, WordLayout::Array(_)) {
                    out.push(number(group.len() as u32));
                }
                sequence(value.children(), group, out);
            }
            _ => {}
        }
    }
}

/// Reconstruct the word vector just before flattening at 0x169e44a.
/// Assumes allocatable descriptors with byte lengths representable in u32.
/// Normalization or individual size overflow panics. Aggregate errors retain
/// the distinctions of the existing capacity projection.
pub fn encode(values: &[Value<'_>]) -> Result<Vec<[u8; 32]>, CapacityOverflow> {
    let layouts: Vec<_> = values
        .iter()
        .map(|value| {
            value
                .descriptor()
                .layout()
                .expect("request token length overflow")
        })
        .collect();
    let mut words = Vec::with_capacity(encoder_word_capacity(&layouts)? as usize);
    sequence(values, &layouts, &mut words);
    Ok(words)
}
