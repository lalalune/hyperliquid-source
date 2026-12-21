//! #115 0x5ad0690 and 0x5ad07c0. The existing tracker reducer accepts
//! collections in logical iteration order. Here the caller supplies the
//! backing images and the descriptor words determine that order.
use super::ring_maps::slot_entries;
use node115_abci::abci_hash::{
    ReductionRow,
    signature_tracker::{
        HeightRecord, NATIVE_MAP_TREE_TAG, PackedDateTime, QuorumRecord, RecordState, Signature,
        SignatureSet, SignatureTrackerRootInput, reduce_signature_tracker, ring_visit_indices,
    },
};
use std::collections::{BTreeMap, BTreeSet};

// Each caller first obtains a complete fixed-size field or record.
fn fixed<const N: usize>(b: &[u8], at: usize) -> [u8; N] {
    b[at..at + N].try_into().unwrap()
}
fn word(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(fixed(b, at))
}

pub(super) struct Reader<'a> {
    inputs: &'a BTreeMap<u64, &'a [u8]>,
    used: BTreeSet<u64>,
}

/// Ring stride, key width and ring value offset, then the tree node offsets
/// of parent, keys, values, value width, length and edges.
pub(super) type MapLayout = (
    usize,
    usize,
    usize,
    (usize, usize, usize, usize, usize, usize),
);

impl<'a> Reader<'a> {
    pub(super) fn new(inputs: &'a BTreeMap<u64, &'a [u8]>) -> Self {
        Self {
            inputs,
            used: BTreeSet::new(),
        }
    }

    // Claim each nonempty owned allocation once per tracker. A repeated
    // ID must not amplify a small fixture into unrelated nested maps.
    fn buffer(&mut self, id: u64, size: usize) -> Option<&'a [u8]> {
        if size == 0 {
            return Some(&[]);
        }
        if id == 0 || !self.used.insert(id) {
            return None;
        }
        self.inputs.get(&id)?.get(..size)
    }

    pub(super) fn vector(&mut self, field: &[u8], width: usize) -> Option<&'a [u8]> {
        let n = usize::try_from(word(field, 16)).ok()?;
        self.buffer(word(field, 8), n.checked_mul(width)?)
    }

    pub(super) fn records(&mut self, field: &[u8], stride: usize) -> Option<Vec<&'a [u8]>> {
        let len = word(field, 24);
        if len == 0 {
            return Some(Vec::new());
        }
        let capacity = word(field, 0);
        if capacity == NATIVE_MAP_TREE_TAG || len > capacity {
            return None;
        }
        let capacity = usize::try_from(capacity).ok()?;
        let bytes = self.buffer(word(field, 8), capacity.checked_mul(stride)?)?;
        Some(
            ring_visit_indices(capacity, word(field, 16), len)?
                .into_iter()
                .map(|i| &bytes[i * stride..(i + 1) * stride])
                .collect(),
        )
    }

    /// One map's (key, value) pairs in visit order, from ring rows or from
    /// tree nodes. Claiming the root is enough: each other node names its
    /// parent, so it belongs to one tree.
    pub(super) fn entries(
        &mut self,
        field: &[u8],
        (stride, key, offset, slots): MapLayout,
        mut append: impl FnMut(&'a [u8], &'a [u8]) -> Option<()>,
    ) -> Option<()> {
        if word(field, 24) != 0 && word(field, 0) == NATIVE_MAP_TREE_TAG {
            if !self.used.insert(word(field, 8)) {
                return None;
            }
            return slot_entries(field, stride, key, offset, slots, self.inputs, append);
        }
        for row in self.records(field, stride)? {
            append(&row[..key], &row[offset..])?;
        }
        Some(())
    }

    fn map<K: Ord + Clone, V>(
        &mut self,
        field: &[u8],
        stride: usize,
        mut decode: impl FnMut(&mut Self, &[u8]) -> Option<(K, V)>,
    ) -> Option<Vec<(K, V)>> {
        let mut entries = Vec::new();
        let mut keys = BTreeSet::new();
        for raw in self.records(field, stride)? {
            let (key, value) = decode(self, raw)?;
            if !keys.insert(key.clone()) {
                return None;
            }
            entries.push((key, value));
        }
        Some(entries)
    }

    fn by_address(&mut self, b: &[u8]) -> Option<Vec<([u8; 20], Signature)>> {
        self.map(b, 0x60, |_, r| Some((fixed(r, 0), signature(&r[0x18..]))))
    }

    fn votes(&mut self, b: &[u8]) -> Option<Vec<([u8; 32], SignatureSet)>> {
        self.map(b, 0x60, |reader, r| {
            let keyed = reader.map(&r[0x20..], 0x68, |_, s| {
                Some((fixed(s, 0), signature(&s[0x20..])))
            })?;
            let by_address = reader.by_address(&r[0x40..])?;
            Some((fixed(r, 0), SignatureSet { keyed, by_address }))
        })
    }

    fn tracker(&mut self, b: &[u8]) -> Option<SignatureTrackerRootInput> {
        let name = self.vector(b, 1)?;
        std::str::from_utf8(name).ok()?;
        let heights = self.map(&b[0x18..], 0x50, |reader, r| {
            let state = match r[0x28] {
                0 => RecordState::Digest(fixed(r, 0x29)),
                1 => RecordState::Unresolved,
                _ => return None,
            };
            let votes = reader.votes(&r[8..])?;
            Some((word(r, 0), HeightRecord { state, votes }))
        })?;
        let mut quorum_records = Vec::new();
        for r in self.vector(&b[0x48..], 0x68)?.chunks_exact(0x68) {
            quorum_records.push(QuorumRecord {
                height: word(r, 0),
                digest: fixed(r, 0x48),
                first: self.by_address(&r[8..])?,
                second: self.by_address(&r[0x28..])?,
            });
        }
        let height_times = self.map(&b[0x60..], 0x18, |_, r| {
            Some((
                word(r, 0),
                PackedDateTime {
                    date: i32::from_le_bytes(fixed(r, 8)),
                    secs: u32::from_le_bytes(fixed(r, 12)),
                    frac: u32::from_le_bytes(fixed(r, 16)),
                },
            ))
        })?;
        Some(SignatureTrackerRootInput {
            name: name.to_vec(),
            hsc_bits: [word(b, 0x38), word(b, 0x40)],
            heights,
            quorum_records,
            highest_quorum_height: word(b, 0x80),
            height_times,
            adu_bits: word(b, 0x88),
            h_flag: b[0x90],
            h_digest: match b[0x91] {
                0 => None,
                1 => Some(fixed(b, 0x92)),
                _ => return None,
            },
        })
    }
}

fn signature(b: &[u8]) -> Signature {
    Signature {
        r: fixed(b, 0),
        s: fixed(b, 32),
        v: b[64],
    }
}

pub(super) fn rows<'a>(
    image: &'a [u8],
    inputs: &'a BTreeMap<u64, &'a [u8]>,
) -> impl Iterator<Item = ReductionRow> + 'a {
    [(56, 0x3d98), (57, 0x3e50)]
        .into_iter()
        .filter_map(move |(index, start)| {
            let mut reader = Reader::new(inputs);
            let tracker = reader.tracker(&image[start..start + 0xb8])?;
            Some(ReductionRow {
                index,
                value: reduce_signature_tracker(&tracker),
            })
        })
}
