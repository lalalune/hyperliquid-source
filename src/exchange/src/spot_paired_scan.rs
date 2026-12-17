//! Read-only scan at 0x22e85ba..0x22e951f on Linux #115.
//! RE-010-node115-exchange-spot-paired-scan.
use crate::{
    orchestrator::Exchange,
    outcome_orders::{single_pair, OUTCOME_UNIT},
    spot_orders::SpotOrder,
    trading::{OrderError, PreparedType},
    Address,
};
use action_dispatch::accounts::AccountState;
use node115_assets::{OverflowSink, Px, Side, SpotAsset, Sz, Wei};
use node115_orderbook::{would_cross, Book, OrderRecord};

/// Pending removals are in consumption order. Prices in the inverse
/// result are expressed on the submitted market, before 0x22e97b4.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpotPairedScan {
    Direct {
        cancel: Vec<(SpotAsset, u64)>,
    },
    Inverse {
        price: Px,
        lots: Sz,
        cancel: Vec<(SpotAsset, u64)>,
    },
    PostOnlyCross,
    /// Private failure byte before the 0x155 conversion.
    Failed(u8),
}

struct Level {
    price: Px,
    other: Sz,
    own: Sz,
    ids: Vec<u64>,
}

struct Levels<'a> {
    asset: SpotAsset,
    book: Option<&'a Book>,
    next: Option<&'a OrderRecord>,
    cached: Option<Level>,
}

impl<'a> Levels<'a> {
    fn new(exchange: &'a Exchange, asset: SpotAsset, side: Side) -> Self {
        let book = exchange.spot_orders.books.get(&asset);
        Self {
            asset,
            book,
            next: book.and_then(|book| book.best_order(side)),
            cached: None,
        }
    }

    // 0x23ff510 sums the complete FIFO, even when the first maker
    // already has enough liquidity. Identity uses all twenty bytes.
    fn peek(&mut self, user: Address, sink: &mut impl OverflowSink) -> Option<Px> {
        if let Some(level) = &self.cached {
            return Some(level.price);
        }
        let book = self.book?;
        let price = self.next?.limit_px;
        let mut level = Level {
            price,
            other: Sz(0),
            own: Sz(0),
            ids: Vec::new(),
        };
        while let Some(maker) = self.next.filter(|m| m.limit_px == price) {
            if maker.user == user {
                level.own = level.own.sat_add(maker.sz, sink);
                level.ids.push(maker.oid);
            } else {
                level.other = level.other.sat_add(maker.sz, sink);
            }
            self.next = book.next_resting_order(maker, false);
        }
        self.cached = Some(level);
        Some(price)
    }

    fn consume(&mut self, cancel: &mut Vec<(SpotAsset, u64)>) -> Level {
        let mut level = self.cached.take().expect("peeked price level");
        cancel.extend(level.ids.drain(..).map(|oid| (self.asset, oid)));
        level
    }
}

impl Exchange {
    // 0x3c06980 repeats the reverse lookup for each converted price.
    pub(super) fn paired_price(
        &self,
        asset: SpotAsset,
        price: Px,
        state: &AccountState,
    ) -> Result<Px, u8> {
        let pair = self.spot_meta.universe.get(asset.0 as usize).ok_or(3u8)?;
        let base = pair.base.0 as usize;
        let id = self.spot_orders.token_outcomes.get(&pair.base).ok_or(3u8)?;
        let row = state.outcomes.outcomes.get(id).ok_or(4u8)?;
        let other = row.tokens[usize::from(row.tokens[0] == base)];
        if other == base {
            return Err(1);
        }
        single_pair(&state.outcomes, other).ok_or(0u8)?;
        let price = OUTCOME_UNIT.checked_sub(price.0).ok_or(8u8)?;
        if price == 0 {
            Err(9)
        } else {
            Ok(Px(price))
        }
    }

    /// Continue a capped SpotPretrade::Paired row up to the second
    /// outcome lookup. Neither the account nor either book is mutated.
    pub fn scan_spot_pair(
        &self,
        order: &SpotOrder,
        books: [SpotAsset; 2],
        user: Address,
        state: &AccountState,
        sink: &mut impl OverflowSink,
    ) -> Result<SpotPairedScan, OrderError> {
        use SpotPairedScan::*;
        let direct = order.side.as_u8() as usize;
        if books[direct] != order.asset
            || order.lots == 0
            || order.price == 0
            || order.price >= OUTCOME_UNIT
        {
            return Err(OrderError::InvalidLayout);
        }
        let pair = |asset: SpotAsset| {
            self.spot_meta
                .universe
                .get(asset.0 as usize)
                .ok_or(OrderError::InvalidLayout)
        };
        let unit = |asset| {
            self.spot_meta
                .tokens
                .get(pair(asset)?.base.0 as usize)
                .ok_or(OrderError::InvalidLayout)?
                .wei_per_sz()
                .map_err(OrderError::Metadata)
        };
        let market = pair(order.asset)?;
        let token = if order.side == Side::Bid {
            market.quote
        } else {
            market.base
        };
        let mut available = state
            .rewards
            .spot
            .user_states
            .get(&user)
            .and_then(|b| b.get(&(token.0 as usize)))
            .map_or(0, |b| Wei(b.total).sat_sub(Wei(b.hold), sink).0);
        let mut left = order.lots;
        if order.side == Side::Ask {
            left = left.min(available / unit(order.asset)?);
        }
        let post_only = order.order_type == PreparedType::Limit(0);
        let mut streams = [
            Levels::new(self, books[0], Side::Ask),
            Levels::new(self, books[1], Side::Bid),
        ];
        let mut cancel = Vec::new();
        let mut inverse = None;
        let mut lots = Sz(0);
        while available != 0 && left != 0 {
            let mut prices = streams.each_mut().map(|s| s.peek(user, sink));
            if let Some(price) = prices[1 - direct] {
                prices[1 - direct] = match self.paired_price(books[1 - direct], price, state) {
                    Ok(p) => Some(p),
                    Err(code) => return Ok(Failed(code)),
                };
            }
            // 0x22e8e5e..0x22e8e74 always take the ask stream on ties.
            let (index, price) = match prices {
                [Some(a), Some(b)] if a != b && would_cross(order.side, a, Some(b)) => (1, b),
                [Some(a), _] => (0, a),
                [None, Some(b)] => (1, b),
                [None, None] => break,
            };
            if !would_cross(order.side, Px(order.price), Some(price)) {
                break;
            }
            let level = streams[index].consume(&mut cancel);
            // The inverse side releases the user's own resting hold
            // before charging the entire non-self level at the effective price.
            if index != direct && !level.own.is_zero() {
                let rate = if index == 0 {
                    unit(books[index])?
                } else {
                    level.price.0
                };
                let Some(refund) = level.own.0.checked_mul(rate) else {
                    return Ok(Failed(10));
                };
                available = Wei(available).sat_add(Wei(refund), sink).0;
            }
            if level.other.is_zero() {
                continue;
            }
            let rate = if order.side == Side::Bid {
                price.0
            } else {
                unit(order.asset)?
            };
            let Some(cost) = level.other.0.checked_mul(rate) else {
                return Ok(Failed(10));
            };
            let spent = cost.min(available);
            available -= spent;
            let used = left.min(level.other.0);
            left -= used;
            if index != direct {
                let size = used.min(spent / rate);
                if size != 0 {
                    if post_only {
                        return Ok(PostOnlyCross);
                    }
                    lots = lots.sat_add(Sz(size), sink);
                    inverse = Some(price);
                }
            }
        }
        // 0x22e9289 also runs when an empty balance prevented the
        // first pass. Collect through the first level with another user.
        if !post_only && left != 0 {
            let stream = &mut streams[direct];
            while let Some(px) = stream.peek(user, sink) {
                if !would_cross(order.side, Px(order.price), Some(px))
                    || !stream.consume(&mut cancel).other.is_zero()
                {
                    break;
                }
            }
        }
        Ok(match inverse {
            Some(price) => Inverse {
                price,
                lots,
                cancel,
            },
            None => Direct { cancel },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use action_dispatch::outcome::Outcome;
    use node115_assets::{NoopOverflowSink, SpotPairMeta, SpotTokenMeta, Token};
    use node115_orderbook::{tif_name_codec::Tif, InsertOrderRequest};

    #[test]
    fn inverse_hold_funds_the_next_price_without_changing_the_books() {
        let mut exchange = Exchange::new();
        let mut state = AccountState::default();
        let mut sink = NoopOverflowSink;
        let user = [1; 20];
        let books = [SpotAsset(0), SpotAsset(1)];
        exchange.spot_meta.tokens = vec![
            SpotTokenMeta {
                sz_decimals: 0,
                wei_decimals: 8
            };
            4
        ];
        exchange.spot_meta.universe = [1, 3]
            .map(|k| SpotPairMeta {
                base: Token(k),
                quote: Token(0),
            })
            .into();
        state.outcomes.outcomes.insert(
            41,
            Outcome {
                tokens: [1, 3],
                ..Default::default()
            },
        );
        for (i, k) in [1, 3].into_iter().enumerate() {
            exchange.spot_orders.token_outcomes.insert(Token(k), 41);
            state.outcomes.token_spot_pairs.insert(k as usize, vec![i]);
        }
        let balance = state
            .rewards
            .spot
            .user_states
            .entry(user)
            .or_default()
            .entry(0)
            .or_default();
        balance.total = 465_000_000;
        balance.hold = 420_000_000;
        for (oid, px, lots) in [
            (92, 60_000_000, 7),
            (91, 60_000_000, 8),
            (90, 59_000_000, 1),
            (89, 59_000_000, 2),
        ] {
            let maker = InsertOrderRequest {
                builder: None,
                oid,
                user: if oid == 92 { user } else { [2; 20] },
                side: Side::Bid,
                limit_px: Px(px),
                sz: Sz(lots),
                tif: Tif::Gtc,
                reduce_only: false,
                timestamp: 0,
                cloid: None,
            };
            exchange
                .spot_orders
                .book_mut(books[1])
                .append_resting(&maker, maker.sz, None, &mut sink)
                .unwrap();
        }
        let mut order = SpotOrder {
            lots: 9,
            order_type: PreparedType::Limit(1),
            price: 50_000_000,
            asset: books[0],
            side: Side::Bid,
            reduce_only: false,
            client_id: None,
        };
        let scan = |order: &SpotOrder| {
            exchange
                .scan_spot_pair(order, books, user, &state, &mut NoopOverflowSink)
                .unwrap()
        };
        assert_eq!(
            scan(&order),
            SpotPairedScan::Inverse {
                price: Px(41_000_000),
                lots: Sz(9),
                cancel: vec![(books[1], 92)]
            }
        );
        order.order_type = PreparedType::Limit(0);
        assert_eq!(scan(&order), SpotPairedScan::PostOnlyCross);
        assert_eq!(
            exchange.spot_orders.books[&books[1]]
                .get_order(92)
                .unwrap()
                .sz,
            Sz(7)
        );
    }
}
