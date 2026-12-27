type VoteRow = Record<VoteGlobalAction, Digest, Address, ()>;

#[no_mangle]
pub static VOTE_DEFAULT: fn(base::Entry<'static, (), VoteRow>) -> &'static mut VoteRow =
    base::Entry::or_default;
#[inline(never)]
fn insert<K: Ord, V>(slot: base::VacantEntry<K, V>, value: V) {
    let _ = slot.insert_entry(value);
}
#[no_mangle]
pub static VOTE_INSERT: fn(base::VacantEntry<(), VoteRow>, VoteRow) = insert::<(), VoteRow>;
