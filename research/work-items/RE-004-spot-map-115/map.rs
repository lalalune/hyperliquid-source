extern crate base;
use base::Rec;
#[repr(C)]
pub struct Context<'a> {
    side: &'a u8,
    balance: &'a mut [u64; 2],
    inverted: &'a bool,
    meta: &'a base::Meta<'a>,
    token: &'a usize,
    size: &'a u64,
    price: &'a u64,
    other: &'a u64,
}
#[cfg(not(test))]
extern "Rust" {
    #[cold]
    #[track_caller]
    fn overflow_event(code: u8);
}
fn adjust(value: &mut u64, amount: u64, debit: bool) {
    if debit {
        if let Some(x) = value.checked_sub(amount) {
            *value = x
        }
    } else {
        *value = value.checked_add(amount).unwrap_or_else(|| {
            unsafe { overflow_event(0) };
            value.saturating_add(amount)
        })
    }
}
#[no_mangle]
pub fn convert(input: [Rec; 2], c: &mut Context) -> [Result<Rec, u8>; 2] {
    #[inline(always)]
    fn visit(c: &mut Context, mut item: (bool, Rec)) -> Result<Rec, u8> {
        let apply = item.0 == (*c.side != 0);

        if apply {
            item.1.set(*c.balance);
            let direction = *c.inverted;
            let delta = base::checked_sz_to_wei(c.meta, *c.token, *c.size).ok_or(11u8)?;
            adjust(&mut c.balance[0], delta, direction);
            let product = c
                .price
                .checked_mul(*c.size)
                .filter(|v| *v < i64::MAX as u64)
                .ok_or(12u8)?;
            adjust(&mut c.balance[1], product, *c.side == 1);
        }
        Ok(item.1)
    }

    let [a, b] = input;
    let left = visit(c, (false, a));
    let right = visit(c, (true, b));
    [left, right]
}

#[cfg(test)]
mod tests;
#[cfg(test)]
use tests::overflow_event;
