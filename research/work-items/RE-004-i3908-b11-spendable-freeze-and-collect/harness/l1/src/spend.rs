#![forbid(unsafe_code)]
//! Amounts a user can spend on a spot pair.

use std::hint::black_box;
use std::num::NonZeroU64;
use std::sync::LazyLock;

use hl_i3908_b11_one::{spot_index, FastMap};

use crate::ledger::{Balances, Ledger, SpotMeta, User};

static EMPTY: LazyLock<Balances> = LazyLock::new(|| black_box(Balances::default()));

/// Boundary for the GOT slot `0x64e4ef0` (body not modelled).
#[inline(never)]
pub fn to_size(amount: u64, token: usize, meta: &SpotMeta) -> u64 {
    black_box((amount, token, meta as *const _ as usize));
    black_box(1)
}

/// Target `0x3c0dc30` (486 B).
#[inline(never)]
pub fn spendable_3c0dc30(ledger: &Ledger, user: &User, spot: usize, sell: bool, px: NonZeroU64) -> Option<u64> {
    let info = crate::spot_meta::spot(&ledger.meta.spot_infos, spot);
    let token = if sell { info[0] } else { info[1] };
    let balances = ledger.balances.get(user).unwrap_or(&EMPTY);
    let available = balances.tokens.available(token);
    Some(if sell { to_size(available, token, &ledger.meta) } else { available / px })
}

/// Target `0x46de680` (496 B).
#[inline(never)]
pub(crate) fn totals_46de680(tokens: &[usize; 2], balances: &Balances) -> [u64; 2] {
    let [base, quote] = *tokens;
    [balances.tokens.total(base), balances.tokens.total(quote)]
}

#[repr(C)]
pub struct Market {
    pub tag: u32,
    pub words: [u64; 33],
}

pub struct Order<'a> {
    pub spots: &'a FastMap<usize>,
    pub markets: &'a Vec<Market>,
    pub spot: &'a usize,
    pub ledger: &'a Ledger,
    pub user: &'a User,
    pub out: &'a mut Vec<u64>,
}

/// Target `0x59443d0` (385 B).
#[inline(never)]
pub fn collect_59443d0(captured: &mut &mut Order<'_>, item: &u64) -> bool {
    let captured = &mut **captured;
    let item = *item;
    let Some(&index) = spot_index(captured.spots, &item) else { return false };
    if !captured.markets.get(index).is_some_and(|market| market.tag != 2) {
        return false;
    }
    let (ledger, spot, user) = (captured.ledger, *captured.spot, *captured.user);
    let balances = ledger.balances.get(&user).unwrap_or(&EMPTY);
    let [base, quote, ..] = *crate::spot_meta::spot(&ledger.meta.spot_infos, spot);
    totals_46de680(&[base, quote], balances);
    captured.out.push(item);
    false
}

#[inline(never)]
pub fn anchor() {
    black_box(to_size as fn(u64, usize, &SpotMeta) -> u64);
    black_box(spendable_3c0dc30 as fn(&Ledger, &User, usize, bool, NonZeroU64) -> Option<u64>);
    black_box(totals_46de680 as fn(&[usize; 2], &Balances) -> [u64; 2]);
    black_box(collect_59443d0 as fn(&mut &mut Order<'_>, &u64) -> bool);
}
