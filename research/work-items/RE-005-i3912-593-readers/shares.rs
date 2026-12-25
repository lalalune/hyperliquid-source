// SPDX-License-Identifier: MIT
//! The #115 builder header passes its primary address by value and its shares by slice.
use crate::model::Error;
use crate::types::{Address, Exchange};
use std::collections::BTreeSet;

#[repr(C)]
pub struct Share {
    pub amount: u64,
    pub recipient: Address,
}

const _: () = {
    assert!(std::mem::size_of::<Share>() == 32);
    assert!(std::mem::offset_of!(Share, recipient) == 8);
    assert!(std::mem::size_of::<Result<(), Error>>() == 112);
    assert!(std::mem::align_of::<Result<(), Error>>() == 16);
};

#[inline(never)]
fn validate<A>(builder: Address, rows: &[Share], ex: &Exchange<A>) -> Result<(), Error> {
    if rows.is_empty() {
        return Ok(());
    }
    if rows.len() > 5 {
        return Err(Error::E317);
    }
    let mut seen = BTreeSet::new();
    seen.insert(builder);
    let mut total = 0u64;
    for row in rows {
        let recipient = &row.recipient;
        if row.amount == 0 {
            return Err(Error::E318);
        }
        total = total.checked_add(row.amount).ok_or(Error::E318)?;
        if total > 100_000 {
            return Err(Error::E318);
        }
        if !seen.insert(*recipient) {
            return Err(Error::E319);
        }
        if !ex.user_known(recipient) {
            return Err(Error::E320);
        }
    }
    Ok(())
}

// Keep the two concrete callers separate. The per-layout account lookup is out of line.
#[inline(never)]
pub fn simple(a: Address, rows: &[Share], ex: &Exchange<()>) -> Result<(), Error> {
    validate(a, rows, ex)
}
#[inline(never)]
pub fn wide(a: Address, rows: &[Share], ex: &Exchange<[u8; 0xb70]>) -> Result<(), Error> {
    validate(a, rows, ex)
}

// A second caller keeps the consuming iterator's tree walk out of line.
#[inline(never)]
pub fn first_key(set: BTreeSet<Address>) -> Option<Address> {
    set.into_iter().next()
}
