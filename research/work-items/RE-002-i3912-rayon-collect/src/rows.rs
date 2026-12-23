//! Row types: plain words, account-sized bytes, and rows that own memory.
use std::{collections::BTreeMap, hint::black_box};
#[derive(Clone, Copy)]
pub struct Row<const N: usize>(pub [u64; N]);
impl<const N: usize> Default for Row<N> { fn default() -> Self { Self([7; N]) } }
#[derive(Clone, Copy, Default)]
pub struct Small(pub u32);
#[derive(Clone, Copy, Default)]
pub struct User(pub [u8; 20]);
#[derive(Clone, Copy, Default)]
pub struct Tagged(pub User, pub u8, pub bool);
/// Text followed by words.
pub struct Named<const N: usize>(pub String, pub [u64; N]);
impl<const N: usize> Default for Named<N> { fn default() -> Self { Self("x".into(), [3; N]) } }
/// A list of rows between words.
#[repr(C)]
pub struct Keyed<const A: usize, const W: usize, const B: usize>(pub [u64; A], pub Vec<Row<W>>, pub [u64; B]);
impl<const A: usize, const W: usize, const B: usize> Default for Keyed<A, W, B> { fn default() -> Self { Self([1; A], vec![Row::default()], [2; B]) } }
/// The same with an optional list.
#[repr(C)]
pub struct Maybe<const A: usize, const W: usize, const B: usize>(pub [u64; A], pub Option<Vec<Row<W>>>, pub [u64; B]);
impl<const A: usize, const W: usize, const B: usize> Default for Maybe<A, W, B> { fn default() -> Self { Self([1; A], Some(vec![Row::default()]), [2; B]) } }
#[derive(Default)]
#[repr(C)]
pub struct Mapped(pub (u64, u64), pub BTreeMap<u64, u64>);
/// A result with many error kinds, some of which own text.
pub enum Failed { Done([u64; 13]), Text(String), Pair(String, String), Code(u64) }
impl Default for Failed { fn default() -> Self { black_box(Self::Text("e".into())) } }
/// 112 bytes, 16-byte aligned, with owned text in most variants.
pub enum Res { Done(u128, String, [u64; 8]), Text(String), Pair(String, String), Code(u64) }
pub const RTEXT: &str = "r";
impl Default for Res {
    fn default() -> Self {
        black_box(Self::Text(RTEXT.into()))
    }
}
