//! AgentSendAsset preparation (#115 0x2c36330, 0x557cfa0, 0x557d3e0).
use crate::*;
use sx::ext::*;

/// Length limit as an early return (gives `cmp len, 100; ja`).
fn short<T: AsRef<str>>(t: T) -> Result<T, Error> {
    if t.as_ref().len() > 100 {
        return Err(Error::TooLong);
    }
    Ok(t)
}

/// Length limit as an if/else (gives `cmp len, 101; jb`).
fn within<T: AsRef<str>>(t: T) -> Result<T, Error> {
    if t.as_ref().len() <= 100 {
        Ok(t)
    } else {
        Err(Error::TooLong)
    }
}

fn token(s: &State, text: &str) -> Result<usize, Error> {
    if s.disabled {
        return Err(Error::Disabled);
    }
    token_index(text, &s.meta).ok_or_else(|| Error::UnknownToken(text[..text.len()].to_owned()))
}

fn address(s: &str) -> Result<User, Error> {
    parse_address(s).map_err(|_| Error::BadAddress)
}

#[inline(never)]
fn prepare_send_asset(s: &mut State, t: &Texts, extra: Extra) -> Result<Order, Error> {
    let from = short(t.0[5])?;
    let flag = if from.is_empty() { None } else { Some(address(from)?) };
    let user = address(short(t.0[0])?)?;
    let token_text = short(t.0[3])?;
    let index = token(s, token_text)?;
    let amount = amount(&s.meta, index, within(t.0[4])?)?;
    let a = dex(&s.dexes, within(t.0[1])?)?;
    let b = dex(&s.dexes, within(t.0[2])?)?;
    Ok(Order { flag, user, sides: Sides { a, b, index, amount }, extra })
}

/// Caller in the same unit, so the preparation keeps internal linkage.
#[inline(never)]
pub fn entry(s: &mut State, t: &Texts) -> Result<u64, Error> {
    let o = prepare_send_asset(s, t, None)?;
    Ok(o.sides.amount + o.user.0[3] as u64 + o.flag.map(|f| f.0[0]).unwrap_or(9) as u64)
}
