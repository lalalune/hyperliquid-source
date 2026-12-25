#![forbid(unsafe_code)]
use revm_context::database_interface::{DBErrorMarker, EmptyDB, EmptyDBTyped};
use revm_context::primitives::Address;
use revm_context::{JournalEntry, JournalInner};

#[derive(Debug)]
pub enum Never {}
impl core::fmt::Display for Never {
    fn fmt(&self, _: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {}
    }
}
impl core::error::Error for Never {}
impl DBErrorMarker for Never {}
pub type NeverDB = EmptyDBTyped<Never>;

#[inline(never)]
pub fn push_je(v: &mut Vec<JournalEntry>, e: JournalEntry) {
    v.push(e);
}

#[inline(never)]
pub fn push_addr(v: &mut Vec<Address>, a: Address) {
    v.push(a);
}

#[inline(never)]
pub fn load_opt1(
    j: &mut JournalInner<JournalEntry>,
    db: &mut EmptyDB,
    a: Address,
    skip: bool,
) -> bool {
    j.load_account_optional(db, a, false, skip).is_ok()
}

#[inline(never)]
pub fn load_opt2(
    j: &mut JournalInner<JournalEntry>,
    db: &mut NeverDB,
    a: Address,
    skip: bool,
) -> bool {
    j.load_account_optional(db, a, false, skip).is_ok()
}
