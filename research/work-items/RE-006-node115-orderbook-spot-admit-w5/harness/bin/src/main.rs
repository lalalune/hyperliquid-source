#![forbid(unsafe_code)]
#![allow(dead_code, unused_variables)]

use base::*;
use std::hint::black_box;
use std::num::NonZeroU64;

const MAX_PX: u64 = 1_000_000_000_000_000;
const MAX_NTL_CHECK: u64 = u64::MAX / 10;

#[inline(never)]
pub fn wire_to_px(wire: u64, spot: Spot, meta: &SpotMeta) -> Result<u64, Error> {
    black_box((1u8, wire, spot, meta));
    black_box(Ok(1))
}

#[inline(never)]
pub fn wire_to_sz(wire: u64, spot: Spot, meta: &SpotMeta) -> Result<u64, Error> {
    black_box((2u8, wire, spot, meta));
    black_box(Ok(1))
}

#[inline(never)]
fn validate_order<A: Aux>(
    ch: &SpotClearinghouse,
    user: &User,
    spot: Spot,
    sz: u64,
    reduce_only: bool,
    ex: &Exchange<A>,
) -> Result<(), Error> {
    black_box((A::TAG, ch, user, spot, sz, reduce_only, ex));
    black_box(Ok(()))
}

#[inline(never)]
fn tick_sz(meta: &SpotMeta, spot: Spot, px: u64) -> NonZeroU64 {
    black_box((meta, spot, px));
    black_box(NonZeroU64::MIN)
}

#[inline(never)]
fn spot_asset_idx(is_spot: bool, spot: Spot, meta: &SpotMeta) -> u32 {
    if black_box(false) {
        panic!();
    }
    black_box((is_spot, spot, meta));
    black_box(0)
}

#[inline(never)]
fn apply_slippage(meta: &SpotMeta, spot: Spot, side: Side, px: u64, slip: f64) -> u64 {
    black_box((meta, spot, side, px, slip));
    black_box(px)
}

#[inline(never)]
fn check_balance(ch: &SpotClearinghouse, req: &BalanceCheckReq) -> Result<(), BookErr> {
    black_box((ch, req));
    black_box(Ok(()))
}

#[inline(never)]
fn market_status<A: Aux>(ex: &Exchange<A>) -> u8 {
    black_box((A::TAG, ex));
    black_box(2)
}

#[inline(never)]
fn map_book_err(spot: Spot, meta: &SpotMeta, err: BookErr) -> Error {
    Error::BookInsert(err, spot_asset_idx(true, spot, meta))
}

mod order_type_conv {
    use super::*;
    pub fn to_order_type(wire: OrderTypeWire, spot: Spot, meta: &SpotMeta) -> Result<OrderType, Error> {
        let ot = match wire {
            OrderTypeWire::Limit(l) => OrderType::Limit(l),
            OrderTypeWire::Trigger(TriggerOrderWire { trigger_px, is_market, tpsl }) => {
                let trigger_px = wire_to_px(trigger_px, spot, meta)?;
                OrderType::Trigger(TriggerOrder {
                    is_market,
                    trigger_px,
                    tpsl,
                })
            }
        };
        Ok(ot)
    }
}

#[inline]
fn check_overflow_and_scale(ref_px: u64, limit_px: u64, ref_px2: u64, sz: u64, mult: u64) -> Result<u64, Error> {
    let max_px = ref_px2.max(ref_px.max(limit_px));
    if max_px.checked_mul(sz).is_none_or(|v| v > MAX_NTL_CHECK) {
        return Err(Error::OrderNtlOverflow);
    }
    Ok(mult * BASE_NTL_LIMIT)
}

#[repr(C)]
pub struct OrderWireFull {
    pub order_type: OrderTypeWire,
    pub limit_px: u64,
    pub sz: u64,
    pub asset: u32,
    pub cloid: Option<Cloid>,
    pub is_buy: bool,
    pub reduce_only: bool,
}

#[inline(never)]
pub fn admit_spot_order<A: Aux>(
    wire: &OrderWireFull,
    user: &User,
    ex: &Exchange<A>,
) -> Result<SpotOrderInput, Error> {
    let &OrderWireFull {
        asset,
        is_buy,
        limit_px: limit_px_wire,
        sz: sz_wire,
        reduce_only,
        cloid,
        ..
    } = wire;
    let outer = parse_outer_asset(asset, &ex.asset_map, &ex.spot_clearinghouse.meta)?;
    let spot_meta = &ex.spot_clearinghouse.meta;
    let OuterAsset::Spot(spot) = outer else {
        return Err(Error::NotSpotAsset);
    };
    let order_type_wire = wire.order_type;
    if user_is_restricted(user) && !reduce_only {
        return Err(Error::ReduceOnlyRequired);
    }
    let limit_px = wire_to_px(limit_px_wire, spot, spot_meta)?;
    let sz = wire_to_sz(sz_wire, spot, spot_meta)?;
    let side = Side::from_bool(is_buy);
    let order_type = order_type_conv::to_order_type(order_type_wire, spot, spot_meta)?;
    validate_order(&ex.spot_clearinghouse, user, spot, sz, reduce_only, ex)?;
    if let Some(c) = cloid {
        if c == Cloid::zero() {
            return Err(Error::CloidZero);
        }
    }
    let ref_px = spot_ref_px(&ex.spot_clearinghouse, spot, &ex.spot_books);

    let sz_nz = NonZeroU64::new(sz);

    let (ref_px2, check_info): (u64, Option<(u64, u64)>) = match order_type {
        OrderType::Limit(LimitOrderType { tif }) => {
            let mult: u64 = match tif {
                Tif::Alo | Tif::Gtc => 10,
                Tif::Ioc | Tif::FrontendMarket => 1,
                Tif::LiquidationMarket => return Err(Error::InvalidTif),
            };
            let info = if sz_nz.is_some() { Some((limit_px, mult)) } else { None };
            (ref_px, info)
        }
        OrderType::Trigger(TriggerOrder { trigger_px, is_market, .. }) => {
            if trigger_px > MAX_PX || trigger_px % tick_sz(spot_meta, spot, trigger_px).get() != 0 {
                return Err(Error::BookInsert(
                    BookErr::U09,
                    spot_asset_idx(true, spot, spot_meta),
                ));
            }
            let info = if sz_nz.is_some() {
                let check_px = if is_market {
                    apply_slippage(spot_meta, spot, side, trigger_px, 0.1).max(limit_px)
                } else {
                    limit_px
                };
                Some((check_px, 10))
            } else {
                None
            };
            (trigger_px, info)
        }
    };

    if let Some((check_px, mult)) = check_info {
        let err = match check_overflow_and_scale(ref_px, limit_px, ref_px2, sz, mult) {
            Err(e) => Some(e),
            Ok(max_ntl) => {
                let ntl_ok = checked_mul_ntl_inl(check_px, sz).is_some_and(|v| v <= max_ntl);
                if !ntl_ok { Some(Error::OrderNtlTooLarge((max_ntl as f64) / 1e8)) } else { None }
            }
        };
        if let Some(e) = err {
            return Err(e);
        }
        let bal_res = match quote_balance_mode(&ex.spot_clearinghouse, spot) {
            0 => Ok(()),
            2 => {
                let req = BalanceCheckReq {
                    info: get_balance_info(&ex.spot_clearinghouse, spot, &ex.spot_books),
                    user: *user,
                    spot,
                    side,
                    sz,
                    limit_px,
                    flag: true,
                };
                check_balance(&ex.spot_clearinghouse, &req)
            }
            _ => Err(BookErr::U20),
        };
        if let Err(err) = bal_res {
            return Err(map_book_err(spot, spot_meta, err));
        }
    }

    if limit_px > MAX_PX || limit_px % tick_sz(spot_meta, spot, limit_px).get() != 0 {
        return Err(Error::BookInsert(
            BookErr::U00,
            spot_asset_idx(true, spot, spot_meta),
        ));
    }

    let status = market_status(ex);
    if status != 2 && !matches!(order_type_wire, OrderTypeWire::Limit(LimitOrderType { tif: Tif::Alo })) {
        return Err(Error::MarketStatus(status));
    }

    validate_px(&ex.spot_clearinghouse, spot, user, limit_px, ref_px2, ex.max_px_ratio)?;

    Ok(SpotOrderInput {
        sz: sz_nz.map(NonZeroU64::get),
        order_type,
        limit_px,
        spot,
        side,
        reduce_only,
        cloid,
    })
}

fn main() {
    black_box(admit_spot_order::<NoopAux> as fn(&OrderWireFull, &User, &Exchange<NoopAux>) -> Result<SpotOrderInput, Error>);
    black_box(admit_spot_order::<NoopAuxB> as fn(&OrderWireFull, &User, &Exchange<NoopAuxB>) -> Result<SpotOrderInput, Error>);
    black_box(admit_spot_order::<LiveAux> as fn(&OrderWireFull, &User, &Exchange<LiveAux>) -> Result<SpotOrderInput, Error>);
    black_box(wire_to_px as fn(u64, Spot, &SpotMeta) -> Result<u64, Error>);
    black_box(wire_to_sz as fn(u64, Spot, &SpotMeta) -> Result<u64, Error>);
    black_box(tick_sz as fn(&SpotMeta, Spot, u64) -> NonZeroU64);
    black_box(spot_asset_idx as fn(bool, Spot, &SpotMeta) -> u32);
    black_box(apply_slippage as fn(&SpotMeta, Spot, Side, u64, f64) -> u64);
    black_box(check_balance as fn(&SpotClearinghouse, &BalanceCheckReq) -> Result<(), BookErr>);
    black_box(map_book_err as fn(Spot, &SpotMeta, BookErr) -> Error);
    black_box(validate_order::<NoopAux> as fn(&SpotClearinghouse, &User, Spot, u64, bool, &Exchange<NoopAux>) -> Result<(), Error>);
    black_box(validate_order::<NoopAuxB> as fn(&SpotClearinghouse, &User, Spot, u64, bool, &Exchange<NoopAuxB>) -> Result<(), Error>);
    black_box(validate_order::<LiveAux> as fn(&SpotClearinghouse, &User, Spot, u64, bool, &Exchange<LiveAux>) -> Result<(), Error>);
    black_box(market_status::<NoopAux> as fn(&Exchange<NoopAux>) -> u8);
    black_box(market_status::<NoopAuxB> as fn(&Exchange<NoopAuxB>) -> u8);
    black_box(market_status::<LiveAux> as fn(&Exchange<LiveAux>) -> u8);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_exchange<A: Aux>(aux: A) -> Exchange<A> {
        Exchange {
            pad0: [0; 0x80],
            spot_clearinghouse: SpotClearinghouse {
                pad: [0; 0x10],
                meta: SpotMeta { pad: [0; 0x10] },
            },
            pad1: [0; 0x7c0 - 0xa0],
            aux,
            asset_map: AssetMap { pad: [0; 0x10] },
            pad2: [0; 0x3ad8 - 0x7c0 - 0x10],
            spot_books: SpotBooks { pad: [0; 0x10] },
            pad3: [0; 0x4220 - 0x3ad8 - 0x10],
            max_px_ratio: 0.8,
        }
    }

    #[test]
    fn overflow_and_scale_boundaries() {
        assert_eq!(check_overflow_and_scale(10, 20, 30, 5, 10).unwrap(), 10 * BASE_NTL_LIMIT);
        assert_eq!(check_overflow_and_scale(10, 20, 30, 5, 1).unwrap(), BASE_NTL_LIMIT);
        assert!(matches!(
            check_overflow_and_scale(MAX_NTL_CHECK, 1, 1, 2, 1),
            Err(Error::OrderNtlOverflow)
        ));
    }

    #[test]
    fn order_type_conv_limit_and_trigger() {
        let meta = SpotMeta { pad: [0; 0x10] };
        let lim = OrderTypeWire::Limit(LimitOrderType { tif: Tif::Gtc });
        assert_eq!(
            order_type_conv::to_order_type(lim, Spot(0), &meta).unwrap(),
            OrderType::Limit(LimitOrderType { tif: Tif::Gtc })
        );
        let trig = OrderTypeWire::Trigger(TriggerOrderWire {
            trigger_px: 42,
            is_market: true,
            tpsl: Tpsl::Tp,
        });
        assert_eq!(
            order_type_conv::to_order_type(trig, Spot(0), &meta).unwrap(),
            OrderType::Trigger(TriggerOrder {
                is_market: true,
                trigger_px: 1,
                tpsl: Tpsl::Tp,
            })
        );
    }

    #[test]
    fn admit_spot_order_cloid_zero_and_liquidation_rejected() {
        let ex = mk_exchange(NoopAux);
        let user = User([0x11; 20]);
        let wire_zero_cloid = OrderWireFull {
            order_type: OrderTypeWire::Limit(LimitOrderType { tif: Tif::Gtc }),
            limit_px: 100,
            sz: 10,
            asset: 10_000,
            cloid: Some(Cloid::zero()),
            is_buy: true,
            reduce_only: false,
        };
        assert!(matches!(admit_spot_order(&wire_zero_cloid, &user, &ex), Err(Error::CloidZero)));

        let wire_liq = OrderWireFull {
            order_type: OrderTypeWire::Limit(LimitOrderType { tif: Tif::LiquidationMarket }),
            limit_px: 100,
            sz: 10,
            asset: 10_000,
            cloid: None,
            is_buy: false,
            reduce_only: true,
        };
        assert!(matches!(admit_spot_order(&wire_liq, &user, &ex), Err(Error::InvalidTif)));
    }

    #[test]
    fn admit_spot_order_happy_path_all_aux() {
        let user = User([0x22; 20]);
        let wire = OrderWireFull {
            order_type: OrderTypeWire::Limit(LimitOrderType { tif: Tif::Alo }),
            limit_px: 100,
            sz: 10,
            asset: 10_000,
            cloid: Some(Cloid([7u8; 16])),
            is_buy: true,
            reduce_only: false,
        };
        let r1 = admit_spot_order(&wire, &user, &mk_exchange(NoopAux)).unwrap();
        let r2 = admit_spot_order(&wire, &user, &mk_exchange(NoopAuxB)).unwrap();
        let r3 = admit_spot_order(&wire, &user, &mk_exchange(LiveAux([0; 0xb70]))).unwrap();
        assert_eq!(r1, r2);
        assert_eq!(r2, r3);
        assert_eq!(r1.side, Side::Bid);
        assert_eq!(r1.sz, Some(1));
        assert_eq!(r1.cloid, Some(Cloid([7u8; 16])));
    }
}
