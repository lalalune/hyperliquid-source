//! 0x2a88650 and its caller 0x2a88a20: how much `user` can still put into one dex.
use l1::error::Error;
use l1::qtys::Usd;
use l1::spot::{Balance, Balances};
use l1::Address;
use st::State;

/// Eight bytes passed by value. The node tests the lowest bit of the first byte. The caller 0x2a88a20 sets all other bytes
/// to zero; what they mean is unknown.
#[derive(Clone, Copy)]
pub struct Source {
    pub perp: bool,
    pub unknown: [u8; 7],
}

/// The row of `token`, or zeros.
fn balance(rows: &Balances, token: usize) -> Balance {
    rows.rows.get(&token).copied().unwrap_or_default()
}

/// Unused collateral in dex 0, or total less hold of the spot row, in USD.
fn free(state: &State, user: &Address, token: usize, source: Source) -> Result<Usd, Error> {
    if source.perp {
        if token != state.perps.get(0).collateral {
            return Err(Error::Other("token mismatch".to_owned()));
        }
        let dex = state.perps.get(0);
        Ok(dex.value_mode(user, 4, dex.isolated).floor())
    } else {
        let row = balance(state.spot.user(user), token);
        Ok((row.total - row.hold).to_usd())
    }
}

/// `free`, but at most what the limits of the dex leave (cap at +0x488 less use at +0x4a8, if it has limits). An error is 0.
#[inline(never)]
fn room(state: &State, user: &Address, token: usize, source: Source, dex: usize) -> Usd {
    let room = state.perps.get(dex).room();
    free(state, user, token, source).map_or(Usd(0), |free| match room {
        Some(room) => room.min(free),
        None => free,
    })
}

/// Stands for 0x2a88a20, which another packet covers.
pub fn dex_room(state: &State, user: &Address, dex: usize) -> Usd {
    if dex == 0 {
        return Usd(0);
    }
    let token = state.perps.get(dex).collateral;
    room(state, user, token, Source { perp: token == 0, unknown: [0; 7] }, dex)
}

/// More users of the release of `Result<Usd, Error>`, which is a function of its own in the node (0x2aae850).
#[inline(never)]
pub fn release_rows(rows: Vec<Result<Usd, Error>>) {
    for row in rows {
        std::hint::black_box(&row);
        drop(row);
        std::hint::black_box(());
    }
}

#[inline(never)]
pub fn value(row: Result<Usd, Error>) -> Usd {
    std::hint::black_box(&row);
    row.unwrap_or_default()
}
