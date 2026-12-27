// Retain the tracker defaults and another consumer of vacant insertion.
type RoundRow = Record<Claim, Address, Address, Signature>;
type ClaimRow = Votes<Address, Address, Signature>;

#[no_mangle]
pub static ROUND_DEFAULT: fn(base::Entry<'static, u64, RoundRow>) -> &'static mut RoundRow =
    base::Entry::or_default;
#[no_mangle]
pub static CLAIM_DEFAULT: fn(base::Entry<'static, Claim, ClaimRow>) -> &'static mut ClaimRow =
    base::Entry::or_default;

#[inline(never)]
fn insert<K: Ord, V>(slot: base::VacantEntry<K, V>, value: V) {
    let _ = slot.insert_entry(value);
}
#[no_mangle]
pub static ROUND_INSERT: fn(base::VacantEntry<u64, RoundRow>, RoundRow) = insert::<u64, RoundRow>;
#[no_mangle]
pub static CLAIM_INSERT: fn(base::VacantEntry<Claim, ClaimRow>, ClaimRow) = insert::<Claim, ClaimRow>;
