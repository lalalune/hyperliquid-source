#![cfg_attr(not(test), no_std)]
//! Lane B continuation of the #115 Bole free-entry prefix.
extern crate alloc;
use alloc::collections::VecDeque;
use node115_bole_entry_prefix::{prefix, Frontier, Inputs, LookupLane};

#[repr(C)]
pub struct Row {
    pub key: u64,
    pub value: [u64; 22],
}

#[inline(never)]
pub fn search(rows: &VecDeque<Row>, key: &u64) -> Result<usize, usize> {
    rows.binary_search_by(|row| row.key.cmp(key))
}

#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    Stop(Frontier),
    Prepare {
        primary: u64,
        secondary: u64,
        auxiliary: u64,
        float_bits: u64,
        previous_counter: u64,
        row_word: u64,
    },
}

/// Continue only lookup B. The sorted deque supplies the actual storage,
/// length and head. Input.header still selects the lane as in prefix().
/// A tree request stays pending. None retains the prefix domain refusal.
pub fn advance(input: Inputs<'_>, rows: &VecDeque<Row>, counter: &mut u64) -> Option<Step> {
    let selected = prefix(input)?;
    let Frontier::Lookup {
        lane: LookupLane::B,
        primary,
        secondary,
        auxiliary,
        float_bits,
    } = selected
    else {
        return Some(Step::Stop(selected));
    };
    let Some(row) = search(rows, &primary).ok().and_then(|i| rows.get(i)) else {
        return Some(Step::Stop(Frontier::Returned2));
    };
    let previous_counter = *counter;
    *counter = previous_counter.saturating_add(1);
    Some(Step::Prepare {
        primary,
        secondary,
        auxiliary,
        float_bits,
        previous_counter,
        row_word: row.value[2],
    })
}
