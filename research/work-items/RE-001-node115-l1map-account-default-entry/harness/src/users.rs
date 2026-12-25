//! The two callers' closures. They differ only in where the address comes from.
use crate::account::{Account, Address, Context};
use crate::entry::Entry;

/// Only the address at +0x38 is known.
#[repr(C)]
pub struct Request {
    pub head: [u64; 7],
    pub user: Address,
}
type Slot<'a> = Entry<'a, Address, Account>;

pub fn by_address<'a>(slot: Slot<'a>, context: &Context, user: &Address) -> &'a mut Account {
    slot.or_insert_with(|| context.account(user))
}
pub fn by_request<'a>(slot: Slot<'a>, context: &Context, request: &Request) -> &'a mut Account {
    slot.or_insert_with(|| context.account(&request.user))
}
/// A second user of the insertion functions, so that they stay out of line.
pub fn plain<'a>(slot: Slot<'a>, account: Account) -> &'a mut Account {
    slot.or_insert(account)
}
