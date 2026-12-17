// token_delegate (34): the field offsets are those the wrapper reads.
#[repr(C)]
pub struct Delegate {
    prefix: [u64; 4],
    amount: u64,
    pad: [u8; 8],
    dest: User,
    flag: u8,
    remove: u8,
}
#[inline(never)]
fn delegate(
    ex: &mut Exchange,
    user: &User,
    mut dest: User,
    amount: u64,
    remove: u8,
) -> Result<(), ActionError> {
    black_box((ex, user, &mut dest, amount, remove));
    black_box(Ok(()))
}
handler!(route_34(ex, user, a: Delegate), perform_34(a, user, ex));
#[inline(always)]
fn perform_34(a: &Delegate, user: &User, ex: &mut Exchange) -> ActionResultWrap {
    let dest = a.dest;
    let amount = a.amount;
    if amount < LIMIT {
        if let Err(e) = delegate(ex, user, dest, amount, a.remove) {
            return Err(e);
        }
        Ok(Success::Unit)
    } else {
        Err(ActionError::Overflow(amount))
    }
}
