//! Order id as a type of its own crate. Build device: a list of ids also grows here, so that the vector growth function
//! of this element type belongs to this crate and other crates call it through the global offset table.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Oid(pub u64);

/// Ids without repeats.
pub fn distinct(ids: &[Oid]) -> Vec<Oid> {
    let mut out: Vec<Oid> = Vec::new();
    for id in ids { if out.last() != Some(id) { out.push(*id); } }
    out
}
