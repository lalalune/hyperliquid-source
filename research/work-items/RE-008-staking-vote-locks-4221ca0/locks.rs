mod staking {
    use super::{Address, governance::Delegations, time::Moment};

    #[inline(never)]
    pub fn extend(d: &mut Delegations, user: Address, until: Moment) {
        if let Some(rows) = d.0.get_mut(&user) {
            for (_, row) in rows.iter_mut() {
                row.locked_until = row.locked_until.max(until);
            }
        }
    }
}
