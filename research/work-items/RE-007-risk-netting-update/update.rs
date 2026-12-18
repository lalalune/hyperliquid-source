#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(C)]
pub struct Position {
    pub mode: u32,
    pub divisor: u32,
    pub acc: i64,
    pub size: i64,
    pub opaque: u64,
    pub mark: u64,
    pub clear: u64,
    pub rest: [u64; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Success {
    pub position: Position,
    pub balance: i64,
}

// An error defines only the low word. In particular a success with a
// synthetic mode of 2 cannot be distinguished by inspecting that word.
#[repr(C)]
pub union Output {
    pub tag: u32,
    pub full: Success,
}

#[cfg(not(replay))]
unsafe extern "Rust" {
    #[track_caller]
    fn report(code: u8);
}
#[derive(Clone, Copy)]
enum Site {
    Balance,
    Position,
    Change,
    Notional,
}
#[inline(always)]
#[track_caller]
fn overflow(_site: Site) {
    #[cfg(not(replay))]
    unsafe {
        report(0)
    }
    #[cfg(replay)]
    fixture::record(_site);
}

#[inline(always)]
fn balance(x: i64, y: i64) -> i64 {
    x.checked_add(y).unwrap_or_else(|| {
        let limit = x.saturating_add(y);
        overflow(Site::Balance);
        limit
    })
}
#[inline(always)]
fn move_size(x: i64, y: i64) -> i64 {
    x.checked_add(y).unwrap_or_else(|| {
        let limit = x.saturating_add(y);
        overflow(Site::Position);
        limit
    })
}
#[inline(always)]
fn change(x: i64, y: i64) -> i64 {
    x.checked_add(y).unwrap_or_else(|| {
        let limit = x.saturating_add(y);
        overflow(Site::Change);
        limit
    })
}
#[inline(always)]
fn residual(x: i64, y: i64) -> i64 {
    x.checked_sub(y).unwrap_or_else(|| {
        let limit = x.saturating_sub(y);
        overflow(Site::Change);
        limit
    })
}
#[inline(always)]
fn debit(x: i64, y: i64) -> i64 {
    x.checked_sub(y).unwrap_or_else(|| {
        let limit = x.saturating_sub(y);
        overflow(Site::Notional);
        limit
    })
}
#[inline(always)]
fn credit(x: i64, y: i64) -> i64 {
    x.checked_add(y).unwrap_or_else(|| {
        let limit = x.saturating_add(y);
        overflow(Site::Notional);
        limit
    })
}
#[inline(always)]
fn value(price: u64, qty: i64) -> Option<i64> {
    i64::try_from(price).ok()?.checked_mul(qty)
}
#[inline(always)]
fn allocate(amount: i64, part: u64, whole: u64) -> i64 {
    let f = amount as f64 * (part as f64 / whole as f64);
    if !f.is_finite() {
        return 0;
    }
    f.clamp(i64::MIN as f64, i64::MAX as f64) as i64
}
#[inline(always)]
fn apply(
    p: &mut Position,
    price: u64,
    mut delta: i64,
    mut cash: i64,
    floor: i64,
    cap: u64,
) -> Option<i64> {
    if delta == 0 {
        return Some(cash);
    }
    p.clear = 0;
    let old = p.size;
    if change(old, delta).signum() != old.signum() {
        p.mark = 0
    }
    if p.mode != 1 {
        p.size = move_size(old, delta);
        return Some(debit(cash, value(price, delta)?));
    }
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
            Some(mark) => credit(p.acc, mark) >= 0,
            None => old > 0,
        };
        if positive {
            let share = allocate(p.acc, part, total);
            p.acc = debit(p.acc, share);
            cash = debit(balance(cash, share), cost);
            // This independent difference can report even when cash fits.
            let _ = debit(share, cost);
        } else {
            p.acc = debit(p.acc, cost);
            let left = change(old, close);
            if supplied > total && left == 0 {
                cash = balance(cash, p.acc);
                p.acc = 0;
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
        let quotient = exposure.unsigned_abs() / u64::from(p.divisor);
        let fee = i64::try_from(quotient).unwrap();
        p.acc = balance(p.acc, fee);
        cash = debit(cash, fee);
        cash = debit(cash, value(price, delta)?);
        p.size = move_size(p.size, delta);
        p.acc = debit(p.acc, exposure);
        cash = balance(cash, exposure);
    }
    if cash < floor {
        p.acc = debit(p.acc, debit(floor, cash));
        cash = floor;
    }
    if p.size == 0 {
        cash = balance(cash, p.acc);
        p.acc = 0;
    }
    Some(cash)
}

// Object-only probe. The caller must provide the report implementation.
pub unsafe fn update(
    p: &mut Position,
    price: u64,
    delta: i64,
    cash: i64,
    floor: i64,
    cap: u64,
) -> Output {
    match apply(p, price, delta, cash, floor, cap) {
        Some(balance) => {
            #[cfg(replay)]
            fixture::success();
            Output {
                full: Success {
                    position: *p,
                    balance,
                },
            }
        }
        None => Output { tag: 2 },
    }
}

#[cfg(replay)]
mod fixture;
#[cfg(replay)]
fn main() {
    fixture::run()
}
