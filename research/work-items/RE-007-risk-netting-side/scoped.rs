// SPDX-License-Identifier: MIT
// Reuse side.rs types, product, default, and the five other declarations.
#[cfg(not(control))]
#[no_mangle]
pub fn io_cleanup() -> unsafe fn(*mut std::io::Error) {
    std::ptr::drop_in_place
}

#[no_mangle]
pub unsafe fn side(c: &Check, side: u32) -> Option<bool> {
    let [first, second] = c.keys;
    let key = if side == 0 { *first } else { *second };
    let s = c.state;
    let a = unsafe { lookup(&s.accounts, &key) }.unwrap_or(&EMPTY);
    let (value, m) = {
        let sum = unsafe { cross(a, false, 1, MaybeUninit::uninit(), &s.oracle, s) };
        let m = i64::try_from(sum.margin).unwrap();
        (sum.value, m)
    };
    let balance = a.extra as i64;
    let gap = value.checked_sub(m).unwrap_or_else(|| {
        unsafe { report(0) };
        value.saturating_sub(m)
    });
    let delta;
    let floor = balance
        .checked_sub(gap.max(0))
        .ok_or_else(|| Error::E196)
        .map_err(drop)
        .ok()?;
    let u = {
        let mut pos = unsafe { position(a, *c.asset, s) };
        let q = i64::try_from(*c.qty).unwrap();
        delta = if side as u8 == 0 { q } else { -q };
        unsafe { update(&mut pos, *c.price, delta, balance, floor, c.mark.get()) }
    };
    let Position { tag, size, acc, .. } = u.pos;
    if tag == 2 {
        return None;
    }
    let rest = value
        .checked_sub(balance)
        .ok_or_else(|| Error::E196)
        .map_err(drop)
        .ok()?;
    let rest = {
        let r = rest.checked_add(u.balance).ok_or_else(|| Error::E195);
        r.map_or(None, Some)?
    };
    let change = if tag == 0 {
        product(c.mark.get(), delta)?
    } else {
        0
    };
    let rest = {
        let r = rest.checked_add(change).ok_or_else(|| Error::E195);
        r.map_or(None, Some)?
    };
    let mut other = product(c.mark.get(), size).unwrap();
    if tag == 1 {
        other = other.checked_add(acc).unwrap_or_else(|| {
            unsafe { report(0) };
            other.saturating_add(acc)
        });
    }
    Some(((rest >= -100) as u8 & ((tag as u8 ^ 1) | (other >= -100) as u8)) != 0)
}
