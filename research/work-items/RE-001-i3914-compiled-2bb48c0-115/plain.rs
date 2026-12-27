// SPDX-License-Identifier: MIT
// Adapted from attempt in RE-010-i3919-lending-attempt-callers (MIT).
#[inline]
fn plain_two(user: &UserBole, req: PlainAttempt<'_>, factor: Option<f64>) -> Result<Option<Done>, Error> {
    let amount = if let Some(a) = req.amount {
        a
    } else {
        max_amount(
            user,
            req.token,
            req.op,
            Limits {
                class: req.skips.b,
                skip_user_cap: Kind::Plain,
                target: match req.reserves.target_check.then_some(req.skips.a) {
                    Some(Level::Margin) => Some(SCALE / 100 * 90),
                    Some(Level::Liquidatable) => Some(SCALE / 100 * 95),
                    _ => None,
                },
            },
            req.meta,
            req.reserves,
        )?
    };
    let amount = match factor {
        Some(f) => times(amount, f)?,
        None => amount,
    };
    let before = held(req.reserves.reserve(req.token).ok_or(Error::E12)?);
    let (reduce, borrow) = match req.op {
        Op::Borrow => (false, true),
        Op::Supply(_) => (false, false),
        Op::Repay(_) => (true, true),
        Op::Withdraw => (true, false),
    };
    let checks = Checks { meta: req.meta, level: req.skips.b, target: req.skips.a, skip_user_cap: Kind::Plain };
    let (Some(mut applied), amount) = apply(
        user,
        Req { address: req.address, token: req.token, borrow, reduce, amount, reserves: req.reserves, checks },
    )?
    else {
        return Ok(None);
    };
    accrue(&mut applied.reserve, &req.time, req.reserves.param);
    let after = held(&applied.reserve);
    if after >= before {
        if after > before {
            if after.0 - before.0 != amount.0 {
                return Err(Error::E12);
            }
            if let Op::Supply(asked) | Op::Repay(asked) = req.op {
                if asked < amount {
                    return Err(Error::E8);
                }
            }
        } else {
            return Err(Error::E12);
        }
    } else if before.0 - after.0 != amount.0 {
        return Err(Error::E12);
    }
    Ok(Some(Done { applied, amount, up: after >= before }))
}
