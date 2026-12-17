//! Spot cancellation and reservation release at 0x2c31ae0 on #115.
//! RE-010-node115-exchange-spot-removal.
use crate::{
    clock::ExchangeTime,
    orchestrator::Exchange,
    perp_removal::{clear_peer, removal_record},
    spot_fill_size::SpotMatchProgress,
    spot_preprocess::SpotCancellation,
    trading::OrderError,
};
use action_dispatch::accounts::AccountState;
use node115_assets::{OverflowSink, SpotAsset, Wei};
use node115_orderbook::{
    detach_from_parent,
    level_change_record::{Record, Route},
    tif_name_codec::Tif,
    OrderRecord, OrderRelations,
};
use std::collections::BTreeSet;
use OrderError::InvalidLayout;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpotRemoval {
    pub asset: SpotAsset,
    pub order: OrderRecord,
    pub tif: Tif,
    pub unspecified: bool,
    pub time: ExchangeTime,
    pub code: u8,
}

impl SpotRemoval {
    pub fn level_change(&self) -> Record {
        removal_record(Route::Spot, self.asset.0, &self.order)
    }
}

impl Exchange {
    /// 0x46aae30 with market tag one. An inconsistent reverse index
    /// falls back to the ordinary market number.
    pub(crate) fn external_spot(
        &self,
        asset: SpotAsset,
        accounts: &AccountState,
    ) -> Result<u32, OrderError> {
        let number = self.spot_number(asset, accounts)?;
        Ok(match number {
            0..100_000 => number as u32 + 10_000,
            100_000_000.. => u32::try_from(number).unwrap_or(u32::MAX),
            _ => u32::MAX,
        })
    }

    pub(crate) fn spot_number(
        &self,
        asset: SpotAsset,
        accounts: &AccountState,
    ) -> Result<u64, OrderError> {
        let base = self
            .spot_meta
            .universe
            .get(asset.0 as usize)
            .ok_or(InvalidLayout)?
            .base;
        if let Some(&id) = self.spot_orders.token_outcomes.get(&base) {
            if let Some(side) = accounts
                .outcomes
                .outcomes
                .get(&id)
                .and_then(|row| row.tokens.iter().position(|&t| t == base.0 as usize))
            {
                let packed = id.saturating_mul(10).saturating_add(side as u64);
                return Ok(packed.saturating_add(100_000_000));
            }
        }
        Ok(asset.0)
    }

    /// 0x23cdf70 snapshots each list before child removals compact it.
    /// This covers ordinary resting slots, with an empty secondary map.
    pub fn cancel_spot_order(
        &mut self,
        accounts: &mut AccountState,
        request: SpotCancellation,
        time: ExchangeTime,
        sink: &mut impl OverflowSink,
    ) -> Result<Vec<SpotRemoval>, OrderError> {
        let removed = self.unlink_spot_orders(accounts, request, time, true, sink)?;
        if removed.is_empty() {
            return Err(OrderError::SpotCancel {
                external: self.external_spot(request.asset, accounts)?,
                reason: 0,
            });
        }
        Ok(removed)
    }

    /// RE-010-node115-exchange-spot-maker-removal. At 0x23f2cd2
    /// only the status vector protects peers. Cancellation requests
    /// are visited after all status rows, including repeated IDs.
    pub fn remove_spot_makers(
        &mut self,
        asset: SpotAsset,
        progress: &SpotMatchProgress,
        accounts: &mut AccountState,
        time: ExchangeTime,
        sink: &mut impl OverflowSink,
    ) -> Result<Vec<SpotRemoval>, OrderError> {
        let protected: BTreeSet<_> = progress.statuses.iter().map(|s| s.oid).collect();
        let mut removed = Vec::new();
        for row in &progress.statuses {
            let user = row.user;
            let oid = row.oid;
            let peer = self
                .spot_orders
                .books
                .get_mut(&asset)
                .and_then(|book| book.find_order_mut(&user, oid))
                .and_then(|order| order.peer_oid);
            if let Some(other) = peer.filter(|id| !protected.contains(id)) {
                clear_peer(self.spot_orders.book_mut(asset), &user, other);
                let request = SpotCancellation {
                    asset,
                    user,
                    oid: other,
                    code: 11,
                };
                removed.extend(self.unlink_spot_orders(accounts, request, time, true, sink)?);
            }
            let code = match row.code {
                0 => 1,
                1 => continue,
                2 => 5,
                _ => return Err(InvalidLayout),
            };
            let request = SpotCancellation {
                asset,
                user,
                oid,
                code,
            };
            removed.extend(self.unlink_spot_orders(accounts, request, time, false, sink)?);
        }
        for row in &progress.cancellations {
            let request = SpotCancellation {
                asset,
                user: row.user,
                oid: row.oid,
                code: row.code,
            };
            removed.extend(self.unlink_spot_orders(accounts, request, time, true, sink)?);
        }
        Ok(removed)
    }

    fn unlink_spot_orders(
        &mut self,
        accounts: &mut AccountState,
        request: SpotCancellation,
        time: ExchangeTime,
        cascade: bool,
        sink: &mut impl OverflowSink,
    ) -> Result<Vec<SpotRemoval>, OrderError> {
        let SpotCancellation {
            asset,
            user,
            oid,
            code,
        } = request;
        let mut stack = vec![(oid, !cascade)];
        let mut path = BTreeSet::new();
        let mut removed = Vec::new();
        while let Some((id, visited)) = stack.pop() {
            let Some(book) = self.spot_orders.books.get_mut(&asset) else {
                break;
            };
            let Some(order) = book.get_order(id).filter(|r| r.user == user) else {
                continue;
            };
            if !visited {
                if !path.insert(id) {
                    return Err(InvalidLayout);
                }
                stack.push((id, true));
                stack.extend(order.child_oids.iter().rev().map(|&child| (child, false)));
                continue;
            }
            path.remove(&id);
            let (side, price, lots) = (order.side, order.limit_px, order.sz);
            let (tif, unspecified) = book.order_terms(id).ok_or(InvalidLayout)?;
            // The direct 0x23d0600 path clears the parent option in
            // surviving children at 0x23d10f2 without cancelling them.
            for child in order.child_oids.clone() {
                if let Some(row) = book.find_order_mut(&user, child) {
                    row.parent_oid = None;
                }
            }
            clear_peer(book, &user, id);
            detach_from_parent(book, &user, id);
            if let Some(seconds) = self.priority_window_seconds {
                book.expire_level_priority(side, price, time.unix_millis(), seconds);
            }
            let order = book
                .cancel_order(&user, id, sink)
                .map_err(|_| InvalidLayout)?;
            removed.push(SpotRemoval {
                asset,
                order,
                tif,
                unspecified,
                time,
                code,
            });
            let count = self.open_orders.counts.entry(user).or_default();
            *count = count.saturating_sub(1);

            // 0x3c0daf0 reads the remaining lots, even for a partial fill.
            let (token, Some(amount)) = self.spot_reservation(asset, side, price.0, lots.0)? else {
                continue;
            };
            let token = token.0 as usize;
            let rewards = &mut accounts.rewards;
            let balance = rewards
                .spot
                .user_states
                .entry(user)
                .or_default()
                .entry(token)
                .or_default();
            rewards
                .credited_tokens
                .entry(user)
                .or_default()
                .insert(token);
            balance.hold = Wei(balance.hold).sat_sub(Wei(amount), sink).0;
        }
        Ok(removed)
    }
}
