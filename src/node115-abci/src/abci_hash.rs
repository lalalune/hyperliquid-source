//! Node #115 `l1/src/abci/abci_hash.rs` state-root reduction tree MessagePack preimage
//! encoder and root-selector cell integration.
//!
//! Binary anchors:
//! - `RE-009-node115-abci-crate-map`: `0x2bb37c0`, `0x548d8c0`, `0x548dad0` (`abci_hash.rs:28:37`)
//! - `RE-017-abci-root-tree-115`: 59-slot root capture, MessagePack array/u64/0xd9-hex encoding
//! - `RE-009-node115-root-digest-selector` / `RE-009-node115-root-digest-cell-writer`

pub mod compact_exchange;
pub mod qword_ring;
pub mod signature_tracker;
pub mod validator_vote_key;
pub mod vtg_tracker;

pub use node115_abci_blake3::{
    Blake3Hasher, IV as BLAKE3_IV, blake3_hash, compute_leaf_root, compute_preimage_root,
};
pub use node115_abci_checkpoint_replay_fixture::{
    RootSelectorCell, SelectorTrace, select_root_impl,
};

/// Top-level capture slot count observed in node #115 (`RE-017-abci-root-tree-115`).
pub const ROOT_CAPTURE_SLOT_COUNT: usize = 59;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// At 0x41c7780 the row tag at +8 selects bytes at +9 or the aligned
/// vector at +16. Only the two canonical tags are valid Rust values.
#[repr(u8)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReductionNode {
    /// Leaf 32-byte digest serialized as `d9 42 "0x" <64 lowercase hex>`.
    Leaf([u8; 32]) = 0,
    /// Nested indexed child vector.
    Nested(Vec<ReductionRow>) = 1,
}

/// The #115 row drops at 0x2312020 and 0x5b26420 read the node tag at
/// +8 and advance by 48 bytes. Keep the index before the child.
#[repr(C)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReductionRow {
    pub index: u64,
    pub value: ReductionNode,
}

/// Outcomes supplied at the top-level #115 capture boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CaptureSlot {
    /// No child was produced for the initialized slot.
    Empty,
    /// The child reduced to the selected omit status.
    Omitted,
    Value(ReductionNode),
}

/// Collect the surviving rows without renumbering intervening empty slots.
pub fn reduce_top_level_capture(
    slots: [CaptureSlot; ROOT_CAPTURE_SLOT_COUNT],
) -> Vec<ReductionRow> {
    slots
        .into_iter()
        .enumerate()
        .filter_map(|(index, slot)| match slot {
            CaptureSlot::Value(value) => Some(ReductionRow {
                index: index as u64,
                value,
            }),
            CaptureSlot::Empty | CaptureSlot::Omitted => None,
        })
        .collect()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EncodeError {
    ArrayLengthExceedsU32(usize),
}

fn push_array_header(out: &mut Vec<u8>, len: usize) -> Result<(), EncodeError> {
    if len <= 15 {
        out.push(0x90 | (len as u8));
    } else if len <= 0xffff {
        out.push(0xdc);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else if let Ok(len32) = u32::try_from(len) {
        out.push(0xdd);
        out.extend_from_slice(&len32.to_be_bytes());
    } else {
        return Err(EncodeError::ArrayLengthExceedsU32(len));
    }
    Ok(())
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    if value <= 0x7f {
        out.push(value as u8);
    } else if value <= 0xff {
        out.push(0xcc);
        out.push(value as u8);
    } else if value <= 0xffff {
        out.push(0xcd);
        out.extend_from_slice(&(value as u16).to_be_bytes());
    } else if value <= 0xffff_ffff {
        out.push(0xce);
        out.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        out.push(0xcf);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn push_digest_hex(out: &mut Vec<u8>, digest: &[u8; 32]) {
    out.extend_from_slice(b"0x");
    for &b in digest {
        out.push(HEX_LOWER[(b >> 4) as usize]);
        out.push(HEX_LOWER[(b & 0x0f) as usize]);
    }
}

fn push_leaf_hex(out: &mut Vec<u8>, digest: &[u8; 32]) {
    out.extend_from_slice(&[0xd9, 0x42]); // MessagePack str8, length 66.
    push_digest_hex(out, digest);
}

/// Raw ABCI hash sink record at 0x548dbcb..0x548dbf9. The digest and
/// capture belong to the same height. The writer never substitutes the
/// linked L1 hash or the quorum reference for this digest.
pub struct AbciHashRecord<'a> {
    pub height: u64,
    pub digest: [u8; 32],
    pub tree: &'a ReductionNode,
}

impl AbciHashRecord<'_> {
    /// One compact JSON line, in the field order at 0x537d5e0.
    pub fn json_line(&self) -> String {
        use std::io::Write;

        fn quoted_digest(out: &mut Vec<u8>, digest: &[u8; 32]) {
            out.push(b'"');
            push_digest_hex(out, digest);
            out.push(b'"');
        }
        fn push_tree(out: &mut Vec<u8>, tree: &ReductionNode) {
            match tree {
                ReductionNode::Leaf(digest) => quoted_digest(out, digest),
                ReductionNode::Nested(rows) => {
                    out.push(b'[');
                    for (position, row) in rows.iter().enumerate() {
                        if position != 0 {
                            out.push(b',');
                        }
                        write!(out, "[{},", row.index).unwrap();
                        push_tree(out, &row.value);
                        out.push(b']');
                    }
                    out.push(b']');
                }
            }
        }

        let mut line = Vec::new();
        write!(line, r#"{{"height":{},"abci_digest":"#, self.height).unwrap();
        quoted_digest(&mut line, &self.digest);
        line.extend_from_slice(br#","exchange_abci_hash":"#);
        push_tree(&mut line, self.tree);
        line.extend_from_slice(b"}\n");
        String::from_utf8(line).expect("ABCI hash lines contain only ASCII")
    }
}

/// Encode a state-root reduction tree into the exact MessagePack byte preimage
/// documented in `RE-017-abci-root-tree-115`.
pub fn encode_reduction_tree(rows: &[ReductionRow]) -> Result<Vec<u8>, EncodeError> {
    let mut out = Vec::new();
    encode_rows_into(&mut out, rows)?;
    Ok(out)
}

/// Compute the exact 32-byte node #115 BLAKE3 state root over a reduction tree
/// (`0x548dad0 -> slot 0x64e7820 -> 0x41c5140 -> 0x160b3a0 / 0x160bcd0`).
pub fn compute_reduction_tree_root(rows: &[ReductionRow]) -> Result<[u8; 32], EncodeError> {
    let preimage = encode_reduction_tree(rows)?;
    Ok(compute_preimage_root(&preimage))
}

/// Compute the linked L1 digest used by the #115 hardfork and checkpoint paths
/// (`0x457cf60`). Pass the exact serialized state span and the raw 32-byte
/// ABCI digest for the same state. The separate height metadata is outside
/// this composition. Any height encoded in `serialized_state` is hashed.
pub fn compute_linked_l1_digest(serialized_state: &[u8], abci_digest: &[u8; 32]) -> [u8; 32] {
    let state_hash = blake3_hash(serialized_state);
    let mut preimage = [0; 64];
    preimage[..32].copy_from_slice(&state_hash);
    preimage[32..].copy_from_slice(abci_digest);
    blake3_hash(&preimage)
}

/// Encode a complete root node, including a leaf at the root.
pub fn encode_reduction_node(node: &ReductionNode) -> Result<Vec<u8>, EncodeError> {
    match node {
        ReductionNode::Nested(rows) => encode_reduction_tree(rows),
        ReductionNode::Leaf(digest) => {
            let mut out = Vec::with_capacity(68);
            push_leaf_hex(&mut out, digest);
            Ok(out)
        }
    }
}

/// Compute the raw BLAKE3 digest of a complete root node's preimage.
pub fn compute_reduction_node_root(node: &ReductionNode) -> Result<[u8; 32], EncodeError> {
    Ok(compute_preimage_root(&encode_reduction_node(node)?))
}

fn encode_rows_into(out: &mut Vec<u8>, rows: &[ReductionRow]) -> Result<(), EncodeError> {
    push_array_header(out, rows.len())?;
    for row in rows {
        out.push(0x92); // 2-element array: [index, value]
        push_u64(out, row.index);
        match &row.value {
            ReductionNode::Leaf(digest) => push_leaf_hex(out, digest),
            ReductionNode::Nested(children) => encode_rows_into(out, children)?,
        }
    }
    Ok(())
}

/// Compact JSON record for the indexed tree arm of the computed ABCI digest writer.
/// The caller passes the same rows it used for MessagePack hashing.
pub(crate) fn computed_hash_line(height: u64, digest: &[u8; 32], rows: &[ReductionRow]) -> String {
    fn quoted_digest(out: &mut String, digest: &[u8; 32]) {
        out.push_str("\"0x");
        for &byte in digest {
            out.push(HEX_LOWER[usize::from(byte >> 4)] as char);
            out.push(HEX_LOWER[usize::from(byte & 15)] as char);
        }
        out.push('"');
    }

    fn write_rows(out: &mut String, rows: &[ReductionRow]) {
        use std::fmt::Write;
        out.push('[');
        for (ordinal, row) in rows.iter().enumerate() {
            if ordinal > 0 {
                out.push(',');
            }
            write!(out, "[{},", row.index).expect("writing to a String cannot fail");
            match &row.value {
                ReductionNode::Leaf(digest) => quoted_digest(out, digest),
                ReductionNode::Nested(children) => write_rows(out, children),
            }
            out.push(']');
        }
        out.push(']');
    }

    let mut out = format!("{{\"height\":{height},\"abci_digest\":");
    quoted_digest(&mut out, digest);
    out.push_str(",\"exchange_abci_hash\":");
    write_rows(&mut out, rows);
    out.push_str("}\n");
    out
}
