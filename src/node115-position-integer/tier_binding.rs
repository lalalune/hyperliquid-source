//! Position +0x38 to response +0x88 on one stable snapshot.
//! Assumes earlier arithmetic, intervening calls and final asset checks succeed.
use node115_margin_range::{Ring, Row};
use node115_margin_tree_range::Tree;
use selection::Selected;
use std::collections::{BTreeMap, VecDeque};
use tier::{response_byte, Table};
use tier_search::position_tier_search;

/// Logical outer stores. Metadata keys are unique and sorted.
pub enum Metadata<'a> {
    Flat(&'a VecDeque<tier_search::Row>),
    Tree(&'a BTreeMap<u32, [u64; 8]>),
}

pub struct Snapshot<'a> {
    /// None stops at the lazy initialization call.
    pub globals: Option<&'a [[u64; 4]; 50]>,
    pub metadata: Metadata<'a>,
    /// Allocation tokens stand in for native addresses.
    pub allocations: &'a BTreeMap<u64, Vec<Row>>,
    /// Prevalidated by the supplier for the specified (root, height).
    pub trees: &'a BTreeMap<(u64, u64), Tree>,
}

#[derive(Debug, PartialEq)]
pub enum Stop {
    Initialize,
    MissingMetadata,
    /// Host admission error, not a target diagnostic.
    InvalidSnapshot,
    Arithmetic,
}

impl Snapshot<'_> {
    pub fn descriptor(&self, key: u32) -> Result<[u64; 4], Stop> {
        if key < 50 {
            return Ok(self.globals.ok_or(Stop::Initialize)?[key as usize]);
        }
        let words = match &self.metadata {
            Metadata::Flat(rows) => position_tier_search(rows, &key)
                .ok()
                .and_then(|i| rows.get(i))
                .map(|r| &r.payload),
            Metadata::Tree(rows) => rows.get(&key),
        }
        .ok_or(Stop::MissingMetadata)?;
        Ok(words[3..7].try_into().unwrap())
    }

    /// Supply the same position prefix that produced the selected size.
    pub fn range_byte(&self, selected: &Selected, position: &[u8; 60]) -> Result<u8, Stop> {
        let key = u32::from_le_bytes(position[56..60].try_into().unwrap());
        let [cap, token, head, len] = self.descriptor(key)?;
        if cap == 1 << 63 {
            if token == 0 {
                let empty = Ring::new(&[], 0, 0).unwrap();
                return response_byte(selected, Table::Flat(empty)).ok_or(Stop::Arithmetic);
            }
            let tree = self
                .trees
                .get(&(token, head))
                .ok_or(Stop::InvalidSnapshot)?;
            return response_byte(selected, Table::Tree(tree)).ok_or(Stop::Arithmetic);
        }
        let rows = if cap == 0 {
            &[][..]
        } else {
            self.allocations
                .get(&token)
                .filter(|rows| rows.len() as u64 == cap)
                .ok_or(Stop::InvalidSnapshot)?
                .as_slice()
        };
        let ring =
            Ring::new(rows, head as usize, len as usize).map_err(|_| Stop::InvalidSnapshot)?;
        response_byte(selected, Table::Flat(ring)).ok_or(Stop::Arithmetic)
    }
}
