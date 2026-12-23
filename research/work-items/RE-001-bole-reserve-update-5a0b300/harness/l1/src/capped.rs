//! Reserve update with cap checks: 0x5a0b300.
use crate::pool::{move_cash, Failure, Flags, Pool, Side};
use hl_rv_qtys::{mul_div, Units, SCALE};

/// Total against the pool cap, then the holder against its own cap unless skipped.
fn caps(side: &Side, held: Units, index: u64, skip: bool) -> Result<(), Failure> {
    let (cap, user_cap) = (side.cap, side.user_cap);
    let total = mul_div(side.total, index, SCALE, true)?;
    if total > cap {
        return Err(Failure::Cap);
    }
    if !skip {
        let own = mul_div(held, index, SCALE, true)?;
        if own > user_cap {
            return Err(Failure::Cap);
        }
    }
    Ok(())
}

pub fn change(
    mut pool: Pool,
    borrow: bool,
    reduce: bool,
    flags: &Flags,
    amount: &mut Units,
    held: &mut Units,
) -> Result<Pool, Failure> {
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
        caps(side, *held, index, flags.skip_user_cap)?;
        !borrow
    };
    move_cash(&mut pool.cash, add, *amount).map_err(|_| Failure::Cash)?;
    Ok(pool)
}
