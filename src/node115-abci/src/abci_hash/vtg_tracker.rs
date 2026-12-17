//! Raw root subtree of the slot 32 `vtg` tracker (`0x57c0c70`).
//!
//! The slot visitor sends three fields through the runner `0x4e1bea0`: the
//! name string at `+0x00` into child 0, a zero-width field at `+0x38` into
//! child 1 (created as a branch with no children) and the records map at
//! `+0x18` (visitor `0x4da1ba0`, zero-sized keys) into child 2. A record is
//! 0x110 bytes (`0x534b990`): an `Option` of the 0xf0-byte value P at `+0x00`,
//! `None` when the dword there is 0x86, and a map from P to a 0x40-byte value
//! at `+0xf0` (`0x4d9ead0`). P is visited by `0x4719570`, which is not mapped,
//! so only records with `None` and an empty map can be built here. Evidence:
//! `research/work-items/RE-009-node115-vtg-record-root`.
use super::ReductionNode;
use super::signature_tracker::{Node, count};

/// The 0xf0-byte value P (descriptor `0x649c858`, visitor `0x4719570`). Its
/// visitor is not mapped, so this type has no values: `Some` and map entries
/// cannot be constructed until it is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnmappedP {}

/// 0x40-byte value of a record's `+0xf0` map, visited by `0x534b640`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct VtgEntryValue {
    /// Set at `+0x00` (`0x4da3220`): 32-byte keys, zero-sized values.
    pub first: Vec<[u8; 32]>,
    /// Set at `+0x20` (`0x4da1f60`): 20-byte keys, zero-sized values.
    pub second: Vec<[u8; 20]>,
}

/// One 0x110-byte record of the `vtg` records map.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct VtgRecord {
    /// `+0x00`: `Option<P>`; `None` writes LE64(1) into child 1 of the record's
    /// child 0 (`0x532e630`).
    pub candidate: Option<UnmappedP>,
    /// `+0xf0`: map from P to [`VtgEntryValue`], in visit order.
    pub entries: Vec<(UnmappedP, VtgEntryValue)>,
}

/// Fields of the slot 32 tracker in the order `0x57c0c70` visits them.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct VtgTrackerRootInput {
    /// `+0x00`: name string.
    pub name: Vec<u8>,
    /// `+0x18`: records in the order `0x4da1ba0` hands them over (ring or tree
    /// arm, see [`super::signature_tracker::NativeMap`]).
    pub records: Vec<VtgRecord>,
}

/// One set: keys into child 0; the zero-sized values create child 1 at the
/// first element and append nothing (`0x1419df0`, `0x4d3f7f0`); count into
/// child 2.
fn zero_sized_set<const N: usize>(node: &mut Node, keys: &[[u8; N]]) {
    for key in keys {
        node.put(0, key);
    }
    for _ in keys {
        node.put(1, &[]);
    }
    node.put(2, &count(keys.len()));
}

/// Subtree of one map value as `0x534b640` builds it in a two-child branch.
pub fn reduce_entry_value(value: &VtgEntryValue) -> ReductionNode {
    let mut node = Node::branch(2);
    zero_sized_set(node.sub(0, 3), &value.first);
    zero_sized_set(node.sub(1, 3), &value.second);
    node.reduce().expect("value node is always created")
}

/// Build the three-child slot 32 node and reduce it to rows.
pub fn reduce_vtg_tracker(input: &VtgTrackerRootInput) -> ReductionNode {
    let mut root = Node::branch(3);
    root.put(0, &count(input.name.len()));
    root.put(0, &input.name);
    root.sub(1, 0);
    let records = root.sub(2, 3);
    // Zero-sized keys: the first key creates the leaf, no key appends bytes.
    for _ in &input.records {
        records.put(0, &[]);
    }
    for record in &input.records {
        let node = records.sub(1, 2);
        let option = node.sub(0, 2);
        match record.candidate {
            None => option.put(1, &1u64.to_le_bytes()),
            Some(p) => match p {},
        }
        let map = node.sub(1, 3);
        // Any entry would send its P key through 0x4719570 into child 0.
        if let Some((key, _)) = record.entries.first() {
            match *key {}
        }
        map.put(2, &count(record.entries.len()));
    }
    records.put(2, &count(input.records.len()));
    root.reduce().expect("tracker node is always created")
}
