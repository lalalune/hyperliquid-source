use super::Row;
use std::collections::{BTreeMap, VecDeque};

/// Container choice is made after grouping equal 20-byte addresses.
#[derive(Debug, PartialEq, Eq)]
pub enum SignatureMap {
    Small(VecDeque<Row>),
    Large(BTreeMap<[u8; 20], super::BlockSignature>),
}

impl SignatureMap {
    pub fn from_wire(mut rows: Vec<Row>) -> Self {
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows.dedup_by(|later, kept| {
            if later.0 == kept.0 {
                std::mem::swap(later, kept);
                true
            } else {
                false
            }
        });
        if rows.len() > 64 {
            Self::Large(rows.into_iter().collect())
        } else {
            let mut rows = VecDeque::from(rows);
            rows.shrink_to_fit();
            Self::Small(rows)
        }
    }
}
