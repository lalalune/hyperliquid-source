//! Clean-room `#![forbid(unsafe_code)]` reconstruction of node #115 FDE
//! `0x3b84b90..0x3b84ce5` (`341 B`, FDE index `64297`, FDE VA `0xe3ec78`,
//! `CIE 0xca6ed8`, `LSDA = None`, part of #3923 `abci`, cross-referenced
//! with #3914 `l1-shared`).
//!
//! Models the 7-field ABCI state-root tuple dispatch method stored at
//! `.data.rel.ro` `0x648cce0` (slot `+0x18` of vtable `0x648ccc8` for
//! `&Record`, referenced via `.text` LEA at `0x44e781e` in FDE `82159`,
//! `0x44e7700..0x44e78db`):
//! - Dereferences `self: &&Record` (`[rdi]`), builds 7 `&dyn RootNode` fat
//!   pointers at `[rsp+0x08..+0x78]` pairing fields `+0x00`, `+0x18`, `+0x70`,
//!   `+0x84`, `+0x99`, `+0x30`, `+0x50` with their 5 concrete `.data.rel.ro`
//!   vtables (`0x6488430` [24B/8], `0x648cbb0` [20B/1], `0x6488548` [21B/1],
//!   `0x648cbd8` [32B/8], `0x648cc00` [32B/8]).
//! - Packs 7 length-1 slice headers (`[&[&dyn RootNode]; 7]`) at
//!   `[rsp+0x78..+0xe8]` and invokes registered `0x41ae3e0`
//!   (`node115-fp-elf-root-group-41ae3e0`, `1,135 B`), returning with
//!   `LSDA = None`.
//!
//! All crate, type, field, and function names are descriptive placeholders
//! grounded in observed offsets, vtable size/align metadata, and call edges,
//! not recovered private identifiers.

#![forbid(unsafe_code)]

use std::hint::black_box;

/// Placeholder trait matching the 2-method vtable layout (drop, size, align, m0, m1).
pub trait RootNode {
    fn tag(&self) -> usize;
    fn kind(&self) -> usize;
}

/// 24-byte, 8-byte-aligned field (`+0x00`, `+0x18`, vtable `0x6488430`).
#[repr(C)]
pub struct FieldA(pub [u64; 3]);

/// 32-byte, 8-byte-aligned field (`+0x30`, vtable `0x648cbd8`).
#[repr(C)]
pub struct FieldB(pub [u64; 4]);

/// 32-byte, 8-byte-aligned field (`+0x50`, vtable `0x648cc00`).
#[repr(C)]
pub struct FieldC(pub [u64; 4]);

/// 20-byte, 1-byte-aligned field (`+0x70`, vtable `0x648cbb0`).
#[repr(C)]
pub struct FieldD(pub [u8; 20]);

/// 21-byte, 1-byte-aligned field (`+0x84`, `+0x99`, vtable `0x6488548`).
#[repr(C)]
pub struct FieldE(pub [u8; 21]);

impl RootNode for FieldA {
    #[inline(never)]
    fn tag(&self) -> usize {
        black_box(1)
    }
    #[inline(never)]
    fn kind(&self) -> usize {
        black_box(11)
    }
}

impl RootNode for FieldB {
    #[inline(never)]
    fn tag(&self) -> usize {
        black_box(2)
    }
    #[inline(never)]
    fn kind(&self) -> usize {
        black_box(22)
    }
}

impl RootNode for FieldC {
    #[inline(never)]
    fn tag(&self) -> usize {
        black_box(3)
    }
    #[inline(never)]
    fn kind(&self) -> usize {
        black_box(33)
    }
}

impl RootNode for FieldD {
    #[inline(never)]
    fn tag(&self) -> usize {
        black_box(4)
    }
    #[inline(never)]
    fn kind(&self) -> usize {
        black_box(44)
    }
}

impl RootNode for FieldE {
    #[inline(never)]
    fn tag(&self) -> usize {
        black_box(5)
    }
    #[inline(never)]
    fn kind(&self) -> usize {
        black_box(55)
    }
}

/// 176-byte (`0xb0 B`) record whose 7 fields sit at observed offsets
/// `+0x00`, `+0x18`, `+0x30`, `+0x50`, `+0x70`, `+0x84`, `+0x99`.
#[repr(C)]
pub struct Record {
    pub f0: FieldA,
    pub f1: FieldA,
    pub f5: FieldB,
    pub f6: FieldC,
    pub f2: FieldD,
    pub f3: FieldE,
    pub f4: FieldE,
}

/// Models direct callee `0x41ae3e0` (`node115-fp-elf-root-group-41ae3e0`).
#[inline(never)]
pub fn visit_tuple7(state: &mut usize, items: &[&[&dyn RootNode]; 7]) -> u8 {
    let mut acc = 0usize;
    for slot in items {
        acc = acc.wrapping_add(slot.len());
        if let Some(first) = slot.first() {
            acc = acc.wrapping_add(first.tag());
        }
    }
    *state = acc;
    black_box((state as *mut _, items as *const _));
    black_box(0u8)
}

/// Reconstructed node #115 FDE `0x3b84b90..0x3b84ce5` (`341 B`).
#[inline(never)]
pub fn dispatch_record(rec: &&Record, state: &mut usize) -> u8 {
    let r = *rec;
    let a0: [&dyn RootNode; 1] = [&r.f0];
    let a1: [&dyn RootNode; 1] = [&r.f1];
    let a2: [&dyn RootNode; 1] = [&r.f2];
    let a3: [&dyn RootNode; 1] = [&r.f3];
    let a4: [&dyn RootNode; 1] = [&r.f4];
    let a5: [&dyn RootNode; 1] = [&r.f5];
    let a6: [&dyn RootNode; 1] = [&r.f6];
    let tuple7: [&[&dyn RootNode]; 7] = [&a0, &a1, &a2, &a3, &a4, &a5, &a6];
    visit_tuple7(state, &tuple7)
}

fn main() {
    black_box(dispatch_record as *const ());
    black_box(visit_tuple7 as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};

    #[test]
    fn vtable_sizes_and_alignments_match_rodata_metadata() {
        assert_eq!((size_of::<FieldA>(), align_of::<FieldA>()), (24, 8));
        assert_eq!((size_of::<FieldB>(), align_of::<FieldB>()), (32, 8));
        assert_eq!((size_of::<FieldC>(), align_of::<FieldC>()), (32, 8));
        assert_eq!((size_of::<FieldD>(), align_of::<FieldD>()), (20, 1));
        assert_eq!((size_of::<FieldE>(), align_of::<FieldE>()), (21, 1));
    }

    #[test]
    fn record_field_offsets_match_observed_displacements() {
        assert_eq!(offset_of!(Record, f0), 0x00);
        assert_eq!(offset_of!(Record, f1), 0x18);
        assert_eq!(offset_of!(Record, f5), 0x30);
        assert_eq!(offset_of!(Record, f6), 0x50);
        assert_eq!(offset_of!(Record, f2), 0x70);
        assert_eq!(offset_of!(Record, f3), 0x84);
        assert_eq!(offset_of!(Record, f4), 0x99);
    }

    #[test]
    fn dispatch_record_visits_all_seven_singleton_slices() {
        let rec = Record {
            f0: FieldA([1, 2, 3]),
            f1: FieldA([4, 5, 6]),
            f5: FieldB([7, 8, 9, 10]),
            f6: FieldC([11, 12, 13, 14]),
            f2: FieldD([0xAA; 20]),
            f3: FieldE([0xBB; 21]),
            f4: FieldE([0xCC; 21]),
        };
        let r = &rec;
        let mut state = 0usize;
        let rc = dispatch_record(&r, &mut state);
        assert_eq!(rc, 0);
        // 7 singleton lengths (7) + tags (1 + 1 + 4 + 5 + 5 + 2 + 3 = 21) = 28
        assert_eq!(state, 28);
    }

    #[test]
    fn trait_object_kinds_are_distinct_across_five_vtable_types() {
        let rec = Record {
            f0: FieldA([0; 3]),
            f1: FieldA([0; 3]),
            f5: FieldB([0; 4]),
            f6: FieldC([0; 4]),
            f2: FieldD([0; 20]),
            f3: FieldE([0; 21]),
            f4: FieldE([0; 21]),
        };
        let kinds = [
            rec.f0.kind(),
            rec.f1.kind(),
            rec.f2.kind(),
            rec.f3.kind(),
            rec.f4.kind(),
            rec.f5.kind(),
            rec.f6.kind(),
        ];
        assert_eq!(kinds, [11, 11, 44, 55, 55, 22, 33]);
    }

    #[test]
    fn slice_array_footprint_matches_stack_frame_slice_slots() {
        assert_eq!(size_of::<&dyn RootNode>(), 16);
        assert_eq!(size_of::<[&[&dyn RootNode]; 7]>(), 7 * 16);
        assert_eq!(7 * 16 + 7 * 16, 0xe0);
    }
}
