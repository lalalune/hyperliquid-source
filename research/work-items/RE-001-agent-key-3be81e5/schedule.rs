
#[inline]
pub fn schedule(
    pending: &mut IndexMap<Address, Pending>,
    pair: (Address, Address),
    now: &DT,
) {
    let set = pending.entry(pair.1).or_default();
    let until = now
        .checked_add_signed(chrono::TimeDelta::nanoseconds(
            seconds(6.0).as_nanos().min(i64::MAX as u128) as i64,
        ))
        .unwrap_or(DT::MAX);
    set.insert((pair.0, until));
}

#[inline]
pub fn drain(tree: std::collections::BTreeSet<Address>) {
    drop(tree.into_iter());
}
