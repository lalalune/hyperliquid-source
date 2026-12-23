//! Reserve update without cap checks: 0x5a0b6e0. The flags argument is passed but unread.
use crate::pool::{move_cash, Flags, Pool};
use hl_rv_qtys::{mul_div, MathError, Units, SCALE};

pub fn change(
    mut pool: Pool,
    borrow: bool,
    reduce: bool,
    _flags: &Flags,
    amount: &mut Units,
    held: &mut Units,
) -> Result<Pool, MathError> {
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
