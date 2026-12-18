use super::{Leverage, Position};
#[inline(always)]
#[track_caller]
fn overflow() {
    crate::qty::quantity_alert(0, std::panic::Location::caller())
}
#[inline(always)]
fn balance(x: i64, y: i64) -> i64 {
    x.checked_add(y).unwrap_or_else(|| {
        let limit = x.saturating_add(y);
        overflow();
        limit
    })
}
#[inline(always)]
fn move_size(x: i64, y: i64) -> i64 {
    x.checked_add(y).unwrap_or_else(|| {
        let limit = x.saturating_add(y);
        overflow();
        limit
    })
}
#[inline(always)]
fn change(x: i64, y: i64) -> i64 {
    x.checked_add(y).unwrap_or_else(|| {
        let limit = x.saturating_add(y);
        overflow();
        limit
    })
}
#[inline(always)]
fn residual(x: i64, y: i64) -> i64 {
    x.checked_sub(y).unwrap_or_else(|| {
        let limit = x.saturating_sub(y);
        overflow();
        limit
    })
}
#[inline(always)]
fn debit(x: i64, y: i64) -> i64 {
    x.checked_sub(y).unwrap_or_else(|| {
        let limit = x.saturating_sub(y);
        overflow();
        limit
    })
}
#[inline(always)]
fn credit(x: i64, y: i64) -> i64 {
    x.checked_add(y).unwrap_or_else(|| {
        let limit = x.saturating_add(y);
        overflow();
        limit
    })
}
#[inline(always)]
fn value(price: u64, qty: i64) -> Option<i64> {
    i64::try_from(price).ok()?.checked_mul(qty)
}
#[inline(always)]
fn allocate(amount: i64, part: i64, whole: u64) -> i64 {
    let f = amount as f64 * (part as f64 / whole as f64);
    let low = i64::MIN as f64;
    let high = i64::MAX as f64;
    let share = if !f.is_finite() {
        0.0
    } else if !(low <= f && f <= high) {
        f.clamp(low, high)
    } else {
        f
    };
    share as i64
}
#[inline(never)]
pub(super) fn transition(
    mut p: Position,
    price: u64,
    mut delta: i64,
    mut cash: i64,
    floor: i64,
    cap: u64,
) -> Option<(Position, i64)> {
    if delta != 0 {
        p.funding[1] = 0;
        let old = p.size;
        if change(old, delta).signum() != old.signum() {
            p.funding[0] = 0
        }
        let Leverage::Isolated {
            leverage,
            raw_usd: ref mut acc,
        } = p.leverage
        else {
            p.size = move_size(old, delta);
            return Some((p, debit(cash, value(price, delta)?)));
        };
        if old != 0 && (old > 0) != (delta > 0) {
            let total = old.unsigned_abs();
            let supplied = delta.unsigned_abs();
            let part = supplied.min(total);
            let close = if delta < 0 {
                -i64::try_from(part).unwrap()
            } else {
                part as i64
            };
            let cost = value(price, close)?;
            let positive = match value(price, old) {
                Some(mark) => credit(*acc, mark) >= 0,
                None => old > 0,
            };
            if positive {
                // Opposite signs imply one positive i64 magnitude, so the minimum fits.
                let share = allocate(*acc, part as i64, total);
                *acc = debit(*acc, share);
                cash = debit(balance(cash, share), cost);
                // This independent difference can report even when cash fits.
                let _ = debit(share, cost);
            } else {
                *acc = debit(*acc, cost);
                let left = change(old, close);
                if supplied > total && left == 0 {
                    cash = balance(cash, *acc);
                    *acc = 0;
                }
            }
            delta = residual(delta, close);
            p.size = move_size(old, close);
        }
        if delta != 0 && (p.size == 0 || (p.size > 0) == (delta > 0)) {
            let bound = if delta > 0 {
                cap.min(price)
            } else {
                cap.max(price)
            };
            let exposure = value(bound, delta)?;
            let quotient = exposure.unsigned_abs() / u64::from(leverage.get());
            let fee = i64::try_from(quotient).unwrap();
            *acc = balance(*acc, fee);
            cash = debit(cash, fee);
            cash = debit(cash, value(price, delta)?);
            p.size = move_size(p.size, delta);
            *acc = debit(*acc, exposure);
            cash = balance(cash, exposure);
        }
        if cash < floor {
            *acc = debit(*acc, debit(floor, cash));
            cash = floor;
        }
        if p.size == 0 {
            cash = balance(cash, *acc);
            *acc = 0;
        }
    }
    Some((p, cash))
}
