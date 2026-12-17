#![forbid(unsafe_code)]
//! Amounts a user can spend on a spot pair.

use std::hint::black_box;
use std::sync::LazyLock;

use crate::fast::FastMap;

use crate::ledger::{Balances, Ledger, SpotMeta, User};

static EMPTY: LazyLock<Balances> = LazyLock::new(|| black_box(Balances::default()));

/// Boundary for `0x46de680` (body not claimed).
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

/// Target `0x2427190` (445 B).
#[inline(never)]
pub fn collect_2427190(captured: &mut &mut Order<'_>, item: &u64) -> bool {
    let captured = &mut **captured;
    let item = *item;
    let Some(&index) = captured.spots.get(&item) else { return false };
    if !captured.markets.get(index).is_some_and(|market| market.tag != 2) {
        return false;
    }
    let (ledger, spot, user) = (captured.ledger, *captured.spot, *captured.user);
    let balances = ledger.balances.get(&user).unwrap_or(&EMPTY);
    let [base, quote, ..] = ledger.meta.spot_infos[spot];
    totals_46de680(&[base, quote], balances);
    captured.out.push(item);
    false
}

#[inline(never)]
pub fn anchor() {
    black_box(totals_46de680 as fn(&[usize; 2], &Balances) -> [u64; 2]);
    black_box(crate::fast::spots_aux as fn(&FastMap<usize>, u64, u64) -> usize);
    black_box(collect_2427190 as fn(&mut &mut Order<'_>, &u64) -> bool);
}
