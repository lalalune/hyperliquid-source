//! State caller projection for the #115 indirect triplet insertion crate.
use node115_indirect_triplet_insert::{insert, Record};
/// Local outcomes of the state caller. Large leaves the output untouched
/// and requires a separate implementation of the indirect call.
#[derive(Debug, PartialEq, Eq)]
pub enum Dispatch {
    Bypass,
    Inserted,
    Large,
}

/// Project the tag-2 path at 0x2e0f518 through the small-sort join.
/// Supply initialized slots in physical order and one output per live slot.
/// Payloads are byte offsets from the slot base. Key coordinates identify
/// pre-sort logical positions, so equal triples retain distinct origins.
///
/// The caller normalizes the head by at most one capacity. Invalid span
/// inputs are rejected by this adapter, outside the native contract.
pub fn project_ring(slots: &[[u8; 120]], head: usize, out: &mut [Record]) -> Dispatch {
    let n = out.len();
    if n == 0 {
        return Dispatch::Bypass;
    }
    let capacity = slots.len();
    let start = head.checked_sub(capacity).unwrap_or(head);
    assert!(n <= capacity && start < capacity);
    if n > 20 {
        return Dispatch::Large;
    }

    let mut keys = [[0; 3]; 20];
    let indices = (start..capacity).chain(0..start);
    for (logical, physical) in indices.take(n).enumerate() {
        out[logical] = Record {
            payload: (physical * 120) as u64,
            key: logical,
        };
        if n > 1 {
            for (word, bytes) in keys[logical]
                .iter_mut()
                .zip(slots[physical][32..44].chunks_exact(4))
            {
                *word = u32::from_le_bytes(bytes.try_into().unwrap());
            }
        }
    }
    if n == 1 {
        Dispatch::Bypass
    } else {
        insert(out, &keys[..n], 1).unwrap();
        Dispatch::Inserted
    }
}
