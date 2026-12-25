//! Secondary-map type-3 descriptions, node #115 at 0x23cf34c.
//! See RE-010-node115-exchange-perp-stored-description.
use crate::{
    clock::ExchangeTime, perp_links::PerpChildStatus, perp_trigger_cleanup::PerpStoredRemoval, trading::OrderError, Address,
};
use node115_assets::{PerpAsset, PerpMeta, Px, Side};
use node115_orderbook::{OrderDescription, Tpsl, TriggerCondition};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retracement {
    Price(Px),
    /// Fraction in units of 1 / 100,000.
    Fraction(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PerpTriggerRule {
    Fixed {
        condition: TriggerCondition,
        unspecified: bool,
    },
    Trailing {
        activation: Px,
        retracement: Retracement,
        best: Px,
        description: OrderDescription,
    },
}

impl PerpTriggerRule {
    pub fn description(&self) -> OrderDescription {
        match self {
            Self::Fixed { condition, .. } => condition.description(),
            Self::Trailing { description, .. } => *description,
        }
    }
}

impl Retracement {
    /// 0x23ddf54..0x23de10c. Zero best means no price yet. Only
    /// proportional retracements receive a minimum of one tick.
    pub fn trigger_price(self, side: Side, best: Px) -> Px {
        if best.0 == 0 {
            return Px(0);
        }
        Px(match self {
            Self::Price(amount) => match side {
                Side::Bid => best.0.checked_add(amount.0).unwrap_or(0),
                Side::Ask => best.0.saturating_sub(amount.0),
            },
            Self::Fraction(amount) => {
                let divisor = if side == Side::Ask {
                    -100_000.0
                } else {
                    100_000.0
                };
                let factor = amount as f64 / divisor + 1.0;
                ((factor * best.0 as f64).round() as u64).max(1)
            }
        })
    }
}

/// Typed operands of the formatting calls, including the distinct
/// activation and best-price sentinels of a trailing order.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum TriggerText {
    Fixed {
        above: bool,
        price: f64,
    },
    Trailing {
        above: bool,
        activation: Option<f64>,
        distance: f64,
        percent: bool,
        best: Option<f64>,
    },
}

impl TriggerText {
    pub fn render(&self, decimal: impl Fn(f64) -> String) -> String {
        let direction = |above| if above { "above" } else { "below" };
        match *self {
            Self::Fixed { above, price } => {
                format!("Price {} {}", direction(above), decimal(price))
            }
            Self::Trailing {
                above,
                activation,
                distance,
                percent,
                best,
            } => {
                let start = activation.map_or_else(
                    || "immediate".to_owned(),
                    |p| format!("{} {}", direction(above), decimal(p)),
                );
                let unit = if percent { "%" } else { "" };
                let end = best.map_or_else(|| "waiting".to_owned(), &decimal);
                format!(
                    "Activation {start}, retracement {}{unit}, best {end}",
                    decimal(distance)
                )
            }
        }
    }
}

impl std::fmt::Display for TriggerText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.render(|n| n.to_string()))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct PerpStoredStatus {
    pub asset: PerpAsset,
    pub user: Address,
    pub oid: u64,
    pub symbol: String,
    pub timestamp: u64,
    pub time: ExchangeTime,
    pub description: &'static str,
    pub condition: TriggerText,
    pub price: f64,
    pub size: f64,
    pub trigger_price: f64,
    pub side: Side,
    pub unspecified: bool,
    pub reduce_only: bool,
    pub client_id: Option<[u8; 16]>,
    pub status: u8,
    /// Orders its child list still names (RE-006-i3915-linked-orders).
    pub children: Vec<PerpChildStatus>,
}

impl PerpStoredRemoval {
    /// The order alone; the caller adds the children, if any. Both size
    /// fields use the same number, and the TIF byte is always 5 (absent).
    pub fn describe(
        &self,
        meta: &PerpMeta,
        asset: PerpAsset,
        time: ExchangeTime,
    ) -> Result<PerpStoredStatus, OrderError> {
        let row = &self.removed;
        let order = &row.order;
        let px = |price| meta.px_to_f64(asset, price).map_err(OrderError::Metadata);
        let price = px(order.limit_px)?;
        let ask = order.side == Side::Ask;
        let (trigger, description, condition, unspecified) = match row.rule {
            PerpTriggerRule::Fixed {
                condition,
                unspecified,
            } => {
                let price = px(condition.trigger_px)?;
                let above = ask ^ (condition.tpsl == Tpsl::Sl);
                (
                    price,
                    condition.description(),
                    TriggerText::Fixed { above, price },
                    unspecified,
                )
            }
            PerpTriggerRule::Trailing {
                activation,
                retracement,
                best,
                description,
            } => {
                let (distance, percent) = match retracement {
                    Retracement::Price(p) => (px(p)?, false),
                    Retracement::Fraction(n) => (n as f64 / 100_000.0 * 100.0, true),
                };
                let text = TriggerText::Trailing {
                    above: ask,
                    activation: (activation.0 != 0).then(|| px(activation)).transpose()?,
                    distance,
                    percent,
                    best: (best.0 != 0).then(|| px(best)).transpose()?,
                };
                (
                    px(retracement.trigger_price(order.side, best))?,
                    description,
                    text,
                    false,
                )
            }
        };
        let size = if unspecified {
            0.
        } else {
            meta.sz_to_f64_zero_fast(asset, order.sz.0)
                .map_err(OrderError::Metadata)?
        };
        let description = match description {
            OrderDescription::Limit => "Limit",
            OrderDescription::Market => "Market",
            OrderDescription::StopLimit => "Stop Limit",
            OrderDescription::StopMarket => "Stop Market",
            OrderDescription::TrailingStopMarket => "Trailing Stop Market",
            OrderDescription::TakeProfitLimit => "Take Profit Limit",
            OrderDescription::TakeProfitMarket => "Take Profit Market",
        };
        Ok(PerpStoredStatus {
            asset,
            user: order.user,
            oid: order.oid,
            symbol: meta
                .universe
                .get(asset.local_index() as usize)
                .ok_or(OrderError::InvalidLayout)?
                .name
                .clone(),
            timestamp: order.timestamp,
            time,
            description,
            condition,
            price,
            size,
            trigger_price: trigger,
            side: order.side,
            unspecified,
            reduce_only: order.reduce_only,
            client_id: order.cloid,
            status: self.code,
            children: vec![],
        })
    }
}
