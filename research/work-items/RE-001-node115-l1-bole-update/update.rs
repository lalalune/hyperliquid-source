// RE-001 BOLE reserve projection. The first word is a niche model.
// No field meaning is assigned to the prefix beyond its occupied size.
#[repr(C)]
pub struct Limits {
    total: u64,
    cap: u64,
    user_cap: u64,
    index: u64,
}
#[repr(C)]
pub struct Pool {
    first: Option<u64>,
    ignored: u64,
    cash: u64,
    rest: [u64; 4],
    sides: [Limits; 2],
    other: [u64; 6],
}
#[repr(C)]
pub struct Flags {
    unused: [u8; 10],
    skip: bool,
    tail: [u8; 5],
}

#[cfg(compact)]
type Config = bool;
#[cfg(not(compact))]
type Config = Flags;

#[repr(u8)]
pub enum Failure {
    Cash = 2,
    Cap = 3,
    Math = 12,
}
impl From<MathError> for Failure {
    fn from(_: MathError) -> Self {
        Self::Math
    }
}

#[inline(always)]
fn inc(x: &mut u64, n: u64) {
    *x = x.checked_add(n).unwrap_or_else(|| {
        report::report(0);
        x.saturating_add(n)
    });
}

#[inline(always)]
fn shares(input: u64, index: u64, up: bool) -> Result<u64, Failure> {
    let product = input as u128 * SCALE as u128;
    let divisor = index as u128;
    if divisor == 0 {
        return Err(Failure::Math);
    }
    let quotient = if up {
        product.div_ceil(divisor)
    } else {
        product / divisor
    };
    let out = u64::try_from(quotient).map_err(|_| Failure::Math)?;
    if input == 0 && out != 0 {
        return Err(Failure::Math);
    }
    Ok(out)
}

#[inline(always)]
fn caps(side: &Limits, held: u64, skip: bool) -> Result<(), Failure> {
    let index = side.index;
    let cap = side.cap;
    let limit = side.user_cap;
    let total = mul_div(side.total, index, SCALE, true)?;
    if total > cap {
        return Err(Failure::Cap);
    }
    if !skip && mul_div(held, index, SCALE, true)? > limit {
        return Err(Failure::Cap);
    }
    Ok(())
}

#[inline(never)]
fn change(
    mut r: Pool,
    borrow: bool,
    down: bool,
    flags: Config,
    amt: &mut u64,
    held: &mut u64,
) -> Result<Pool, Failure> {
    let side = &mut r.sides[!borrow as usize];
    let index = side.index;
    let mut n = shares(*amt, index, borrow != down)?;
    let add = if down {
        if n >= *held {
            n = *held;
            *amt = mul_div(n, index, SCALE, borrow)?;
        }
        *held = held.checked_sub(n).ok_or(Failure::Math)?;
        side.total = side.total.checked_sub(n).ok_or(Failure::Math)?;
        borrow
    } else {
        inc(held, n);
        inc(&mut side.total, n);
        #[cfg(compact)]
        let skip = flags;
        #[cfg(not(compact))]
        let skip = flags.skip;
        caps(side, *held, skip)?;
        !borrow
    };
    if add {
        inc(&mut r.cash, *amt);
    } else {
        r.cash = r.cash.checked_sub(*amt).ok_or(Failure::Cash)?;
    }
    Ok(r)
}

#[cfg(compact)]
pub fn wrapper(
    r: Pool,
    b: bool,
    d: bool,
    f: bool,
    n: &mut u64,
    h: &mut u64,
) -> Result<Pool, Failure> {
    change(r, b, d, f, n, h)
}

const _: () = {
    assert!(std::mem::size_of::<Pool>() == 176);
    assert!(std::mem::size_of::<Result<Pool, Failure>>() == 176);
    assert!(std::mem::offset_of!(Pool, cash) == 24);
    assert!(std::mem::offset_of!(Pool, sides) == 64);
    assert!(std::mem::offset_of!(Flags, skip) == 10);
};
