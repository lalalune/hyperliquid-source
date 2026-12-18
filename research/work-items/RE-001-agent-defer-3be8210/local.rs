
#[inline]
fn defer(set: &mut Pending, agent: Address, now: &DT) {
    let until = now
        .checked_add_signed(chrono::TimeDelta::nanoseconds(
            seconds(6.0).as_nanos().min(i64::MAX as u128) as i64,
        ))
        .unwrap_or(DT::MAX);
    set.insert((agent, until));
}
