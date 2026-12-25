//! Stand-in element types for outlined `deserialize_seq::<VecVisitor<T>>` instances.
//! Each type only fixes the element size and which part of it needs drop glue; names and fields are ours.
use super::*;

/// An enum with owned data in several variants, so its drop glue is a switch of its own.
#[derive(De)]
pub enum Owned { A(String), B(Vec<u64>), C(String, String), D, E(Vec<String>), F(String, Vec<u64>), G(Box<String>), H(Vec<(String, u64)>), I(String), J(Vec<u32>), K(Box<Vec<String>>), L(String, Box<u64>) }

/// A smaller enum with owned data.
#[derive(De)]
pub enum Small { A(String), B(Vec<u64>), C(String, String), D }

/// Sixteen bytes of plain data, then one field with drop glue.
#[repr(C)]
#[derive(De)]
pub struct Lead<T> { pub a: u64, pub b: u64, pub v: T }

/// An `Owned` followed by plain words.
#[repr(C)]
#[derive(De)]
pub struct Tail1 { pub t: Owned, pub p: [u64; 32] }
/// An `Owned` followed by more plain words.
#[repr(C)]
#[derive(De)]
pub struct Tail4 { pub t: Owned, pub p: [u64; 32], pub r: [u64; 3] }

/// Two owned fields and plain rows: its drop glue covers the whole element.
#[repr(C)]
#[derive(De)]
pub struct Wide { pub t: Small, pub u: Small, pub p: [[u64; 16]; 9], pub q: [u64; 6] }

#[derive(De)]
struct VecHolder { c: Vec<Wide> }
/// A second reader of the same field: a lone caller would inline the sequence reader.
#[derive(De)]
struct VecHolder2 { a: u64, c: Vec<Wide> }

#[derive(De)]
struct DelayHolder { d: L1Map<Time, Vec<Lead<Tail1>>> }
#[derive(De)]
struct DelayHolder2 { a: u64, d: L1Map<Time, Vec<Lead<Tail1>>> }

/// Each `Vec<Lead<_>>` is read both as a tuple element and as a map value.
#[inline(never)]
pub fn run(b: &[u8]) {
    let s = std::str::from_utf8(b).unwrap_or("");
    let _ = std::hint::black_box(serde_json::from_str::<DelayHolder>(s).map(std::mem::forget));
    let _ = std::hint::black_box(serde_json::from_str::<DelayHolder2>(s).map(std::mem::forget));
    let _ = std::hint::black_box(serde_json::from_str::<VecHolder>(s).map(std::mem::forget));
    let _ = std::hint::black_box(serde_json::from_str::<VecHolder2>(s).map(std::mem::forget));
    let _ = std::hint::black_box(serde_json::from_str::<Vec<(u64, Vec<Lead<Tail1>>)>>(s).map(std::mem::forget));
    let _ = std::hint::black_box(serde_json::from_str::<BTreeMap<u64, Vec<Lead<Tail1>>>>(s).map(std::mem::forget));
    let _ = std::hint::black_box(serde_json::from_str::<Vec<(u64, Vec<Lead<Tail4>>)>>(s).map(std::mem::forget));
    let _ = std::hint::black_box(serde_json::from_str::<BTreeMap<u64, Vec<Lead<Tail4>>>>(s).map(std::mem::forget));
}

const _: () = assert!(std::mem::size_of::<Lead<Tail1>>() == 0x148);
const _: () = assert!(std::mem::size_of::<Lead<Tail4>>() == 0x160);
const _: () = assert!(std::mem::size_of::<Wide>() == 0x510);
