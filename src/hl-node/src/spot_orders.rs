//! Cancels of resting spot orders with the pairs of [`SpotMarketInputs`].
//!
//! `0x23d0600` unlinks the order, lowers the open-order count of its owner and
//! releases what it holds (`0x3c0daf0`): price times lots of the quote token for
//! a bid, the lots in units of the base token for an ask.
//! Evidence: `RE-010-node115-exchange-spot-removal`.

use action_wire::Address;
use clearinghouse::spot_clearinghouse::SpotClearinghouse;
use exchange::action_dispatch::accounts::AccountState;
use exchange::assets::{SpotAsset, SpotMeta, SpotPairMeta, SpotTokenMeta, Token};
use exchange::orchestrator::Exchange;
use exchange::spot_preprocess::SpotCancellation;
use node115_assets::qtys::NoopOverflowSink;
use node115_orderbook::Books;

use crate::perp_ledger::exchange_time;
use crate::spot_deployment::{self, SpotMarketInputs};

/// Cancel one resting order of `user` and the children it still has. An error
/// refuses the block and leaves the state incomplete.
pub(crate) fn cancel(
    ex: &mut Exchange,
    books: &mut Books<u32>,
    (spot, market): (&mut SpotClearinghouse, &SpotMarketInputs),
    user: &Address,
    asset: u32,
    (oid, code): (u64, u8),
    time_ms: u64,
) -> Result<(), String> {
    let index = asset.checked_sub(10_000).ok_or("a book of an unknown perpetual market")?;
    market.check_rows(spot)?;
    if index as usize >= market.pairs.pairs.len() || spot_deployment::book(books, index as usize)?.is_none() {
        return Err("a spot order outside the known pairs".into());
    }
    let time = exchange_time(time_ms).ok_or("block time out of range")?;
    let pair = |p: &crate::spot_pairs::SpotPair| SpotPairMeta {
        base: Token(p.base as u64),
        quote: Token(p.quote as u64),
    };
    let token = |t: &clearinghouse::spot_clearinghouse::SpotTokenSpec| SpotTokenMeta {
        sz_decimals: t.sz_decimals,
        wei_decimals: t.wei_decimals,
    };
    ex.spot_meta = SpotMeta::new(market.pairs.pairs.iter().map(pair).collect(), spot.tokens.iter().map(token).collect());
    let live = books.entry_or_default(asset);
    let request = SpotCancellation { asset: SpotAsset(index.into()), user: *user, oid, code };
    ex.spot_orders.books.insert(request.asset, std::mem::take(live));
    let mut accounts = AccountState::default();
    std::mem::swap(&mut accounts.rewards.spot, spot);
    let removed = ex.cancel_spot_order(&mut accounts, request, time, &mut NoopOverflowSink);
    std::mem::swap(&mut accounts.rewards.spot, spot);
    *live = ex.spot_orders.books.remove(&request.asset).expect("inserted above");
    removed.map(|_| ()).map_err(|error| format!("spot order not removed: {error:?}"))
}
