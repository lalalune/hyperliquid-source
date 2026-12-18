use std::collections::{BTreeMap, VecDeque};

pub type Validator = [u8; 20];

/// Physical row used for the two 32-byte vector reservations.
#[derive(Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Row(pub Validator, pub u64);

#[derive(Debug, PartialEq, Eq)]
pub enum ValidatorMap {
    Small(VecDeque<Row>),
    Large(BTreeMap<Validator, u64>),
}

impl ValidatorMap {
    pub fn from_wire(mut rows: Vec<Row>) -> Self {
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        last_wins(&mut rows);
        if rows.len() > 64 {
            Self::Large(rows.into_iter().map(|Row(k, v)| (k, v)).collect())
        } else {
            let mut rows = VecDeque::from(rows);
            rows.shrink_to_fit();
            Self::Small(rows)
        }
    }
}

#[inline(never)]
fn last_wins(rows: &mut Vec<Row>) {
    rows.dedup_by(|later, kept| {
        if later.0 != kept.0 {
            return false;
        }
        std::mem::swap(later, kept);
        true
    });
}
