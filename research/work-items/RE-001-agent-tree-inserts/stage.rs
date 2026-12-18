
type Pending = std::collections::BTreeSet<(Address, DT)>;

#[inline(never)]
pub fn stage(rows: &mut IndexMap<Address, Pending>, owner: Address, set: Pending) {
    rows.insert(owner, set);
}
