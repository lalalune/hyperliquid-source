// RE-009 #3923, appended to the MIT RE-004 open-order row model.
// The ABCI caller supplies one. Other users can pass a different amount.
#[inline(never)]
pub fn debit(state: &mut OrderState<301>, user: &Address, amount: u64) {
    if let Some(row) = state.open.get_mut(user) {
        row.before[1] = row.before[1].saturating_sub(amount);
    }
}
