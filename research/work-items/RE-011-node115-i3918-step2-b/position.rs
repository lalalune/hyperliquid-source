// MIT. Node #115 precompile 0x0811. Uses the shared address/u64 decoder.
use balances::{Lending, Positions};

fn check_reserve(state: &Lending, token: u64) -> Result<(), NodeError> {
    if !state.prefix.reserves.contains_key(token) {
        return Err(NodeError::Bole(0));
    }
    Ok(())
}

fn position<'a>(positions: &'a Positions, token: &u64) -> Option<&'a [u64; 4]> {
    match positions {
        Positions::Tree(tree) => tree.get(token),
        Positions::Ring(ring) => ring
            .binary_search_by(|entry| entry.token.cmp(token))
            .ok()
            .and_then(|i| ring.get(i))
            .map(|entry| &entry.amounts),
    }
}

#[repr(C)]
pub struct Keys<'a>(&'a Lending, &'a u64, &'a u64);

type Amount = Option<(u64, u64)>;

// 0x46df170. Keep both lookups. A failed conversion also discards that side's basis.
#[inline(never)]
pub fn amounts([[a, x], [b, y]]: [[u64; 2]; 2], keys: Keys<'_>) -> (Amount, Amount) {
    let side = |basis, shares, borrow| {
        let reserve = keys.0.prefix.reserves.get(*keys.1)?;
        let index = if borrow {
            reserve.borrow_index
        } else {
            reserve.supply_index
        };
        let value = u128::from(index) * u128::from(shares) / u128::from(balances::SCALE);
        Some((basis, u64::try_from(value).ok()?))
    };
    (side(a, x, true), side(b, y, false))
}

fn user_amounts(
    state: &Lending,
    user: &UserAddress,
    token: u64,
    original: &u64,
) -> Result<(u64, u64, u64, u64), Halt> {
    let entry = state.user(user.0);
    let values = position(&entry.positions, &token).ok_or_else(|| NodeError::Bole(0))?;
    let (first, second) = amounts(
        [[values[0], values[1]], [values[2], values[3]]],
        Keys(state, &token, original),
    );
    let (a, x) = first.unwrap_or_default();
    let (b, y) = second.unwrap_or_default();
    Ok((a, x, b, y))
}

fn read_position(
    spot: &Spot,
    state: &Lending,
    user: UserAddress,
    token: u64,
) -> Result<(u64, u64, u64, u64), Halt> {
    check_token(token, spot)?;
    check_reserve(state, token)?;
    user_amounts(state, &user, token, &token)
}

#[inline(never)]
fn lending_position(ctx: &ReadContext<'_>, input: &[u8], gas_limit: u64) -> ReadResult {
    let (spot, state) = (ctx.spot, ctx.lending);
    run_read(input, gas_limit, |PositionArgs { user, token }| {
        Ok(read_position(spot, state, user, token)?.abi_encode())
    })
}
