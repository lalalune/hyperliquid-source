// RE-007 #3916. Continuation of side after a successful transition.
    let size = row.size;
    let tag = match row.leverage {
        Leverage::Cross(_) => 0u32,
        Leverage::Isolated { .. } => 1,
    };
    let rest = value
        .checked_sub(balance)
        .ok_or_else(|| Error::E196)
        .map_err(drop)
        .ok()?
        .checked_add(cash)
        .ok_or_else(|| ArithmeticError(Error::E195))
        .map_or(None, Some)?;
    let change = if tag == 0 {
        product(c.mark.get(), delta)?
    } else {
        0
    };
    let rest = {
        let r = rest.checked_add(change).ok_or_else(|| ArithmeticError(Error::E195));
        r.map_or(None, Some)?
    };
    let mut other = product(c.mark.get(), size).unwrap();
    if let Leverage::Isolated { raw_usd: acc, .. } = row.leverage {
        other = other.checked_add(acc).unwrap_or_else(|| {
            notional_limit();
            other.saturating_add(acc)
        });
    }
    Some(((rest >= -100) as u8 & ((other >= -100) as u8 | (tag as u8 ^ 1))) != 0)
}

// Local storage experiment for the two addition errors only.
#[repr(align(16))]
struct ArithmeticError(Error);
const _: () = assert!(std::mem::size_of::<ArithmeticError>() == 112);

#[inline(always)]
fn gap_limit() {
    overflow_event(Kind::K0);
}
