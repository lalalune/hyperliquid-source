//! Reserve update without cap checks, the matched source of 0x5a0b6e0.
use super::reserve::Reserve;
use super::user_state::Flags;
use bv_qtys::{mul_div, MathError, Units, SCALE};
fn move_cash(cash: &mut Units, add: bool, n: Units) -> Result<(), MathError> {
    if add {
        cash.add_reported(n);
        Ok(())
    } else {
        cash.sub_checked(n)
    }
}
pub(crate) fn change(
    mut pool: Reserve,
    borrow: bool,
    reduce: bool,
    _flags: &Flags,
    amount: &mut Units,
    held: &mut Units,
) -> Result<Reserve, MathError> {
    let side = pool.side(borrow);
    let index = side.index;
    let mut shares = mul_div(*amount, SCALE, index, borrow != reduce)?;
    let add = if reduce {
        if shares >= *held {
            shares = *held;
            *amount = mul_div(shares, index, SCALE, borrow)?;
        }
        held.sub_checked(shares)?;
        side.total.sub_checked(shares)?;
        borrow
    } else {
        held.add_reported(shares);
        side.total.add_reported(shares);
        !borrow
    };
    move_cash(&mut pool.cash, add, *amount)?;
    Ok(pool)
}
