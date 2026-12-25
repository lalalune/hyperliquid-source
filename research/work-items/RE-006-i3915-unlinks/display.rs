//! Market conversions and closed-order projection, based on MIT
//! RE-006-i3915-perp-rows, RE-006-i3915-trigger-row and src/exchange/src/spot_status.rs.
//! Market is the instrument selected by the enclosing exchange.
use super::*;

#[derive(Default)]
pub(super) struct Market {
    pub symbol: String,
    pub size_decimals: u8,
    pub quote_decimals: u8,
}
impl Market {
    fn price(&self, x: u64) -> f64 {
        x as f64 / 10u64.pow((self.quote_decimals - self.size_decimals) as u32) as f64
    }
    fn lots(&self, x: u64) -> f64 {
        x as f64 / 10u64.pow(self.size_decimals as u32) as f64
    }
}

#[repr(C)]
pub(super) struct Row {
    pub coin: String,
    pub condition: String,
    pub children: Vec<Row>,
    pub name: String,
    pub price: f64,
    pub size: f64,
    pub id: u64,
    pub time: u64,
    pub stop: f64,
    pub original: f64,
    pub side: bool,
    pub active: bool,
    pub position: bool,
    pub reduce: bool,
    pub client: Option<Client>,
    pub tif: u8,
}
const _: () = {
    assert!(
        offset_of!(Row, price) == 0x60
            && offset_of!(Row, side) == 0x90
            && offset_of!(Row, tif) == 0xa5
    );
};

// Packed-time projection from src/node115-mid-market-order-builder.
pub(super) fn clock_ms([date, seconds, nanos]: [u32; 3]) -> u64 {
    let year = ((date as i32 as i64) >> 13) - 1;
    let days = year * 365 + year.div_euclid(4) - year.div_euclid(100)
        + year.div_euclid(400)
        + ((date >> 4) & 511) as i64
        - 719_163;
    ((days * 86_400 + seconds as i64) * 1000 + (nanos / 1_000_000) as i64).max(0) as u64
}
fn kind(tag: u64) -> String {
    [
        "Limit",
        "Market",
        "Take Profit Market",
        "Take Profit Limit",
        "Stop Market",
        "Stop Limit",
        "Vault Close",
        "Spot Dust Conversion",
        "Borrow Liquidation",
        "Twap Slice",
        "Trailing Stop Market",
    ][tag as usize]
        .into()
}
fn children(b: &Book, user: &User, order: &Core, m: &Market) -> Vec<Row> {
    order
        .children
        .iter()
        .filter_map(|id| {
            // Link edits are owner-checked and slab-first. The status row uses
            // the user's trigger first, then a direct resting ID lookup.
            if let Some(t) = b.users.get(user).and_then(|u| u.triggers.get(id)) {
                Some(trigger(b, t, *user, *id, m))
            } else {
                let i = *b.slots.get(id)?;
                let o = b.orders.get(i)?.as_ref().ok()?;
                Some(rest(b, o, m))
            }
        })
        .collect()
}

#[inline(never)]
pub(super) fn rest(b: &Book, o: &Rest, m: &Market) -> Row {
    let c = &o.order;
    Row {
        coin: m.symbol.clone(),
        condition: if c.kind < 2 { "N/A" } else { "Triggered" }.into(),
        children: children(b, &o.user, c, m),
        name: kind(c.kind),
        price: m.price(c.price),
        size: m.lots(o.size),
        id: o.oid,
        time: c.millis,
        stop: 0.,
        original: m.lots(o.original),
        side: c.side,
        active: false,
        position: o.position,
        reduce: c.reduce,
        client: c.client,
        tif: o.tif,
    }
}

#[inline(never)]
fn trail(c: &Core, t: &Trail, m: &Market) -> (String, f64) {
    let direction = if c.side { "above" } else { "below" };
    let activation = if t.activation == 0 {
        "immediate".into()
    } else {
        format!("{} {}", direction, m.price(t.activation))
    };
    let best = if t.best == 0 {
        "waiting".into()
    } else {
        m.price(t.best).to_string()
    };
    let distance = if t.absolute == 1 {
        m.price(t.delta).to_string()
    } else {
        format!("{}%", t.delta as f64 / 100000. * 100.)
    };
    let condition = format!("Activation {activation}, retracement {distance}, best {best}");
    let price = if t.best == 0 {
        0
    } else if t.absolute == 1 {
        if c.side {
            t.best.saturating_sub(t.delta)
        } else {
            t.best.checked_add(t.delta).unwrap_or(0)
        }
    } else {
        let delta = t.delta as f64 / if c.side { -100000. } else { 100000. };
        ((t.best as f64 * (1. + delta)).round() as u64).max(1)
    };
    (condition, m.price(price))
}

#[inline(never)]
pub(super) fn trigger(b: &Book, t: &Trigger, user: User, id: u64, m: &Market) -> Row {
    let c = t.core();
    let (condition, stop, position, children) = match t {
        Trigger::Normal(_, p) => {
            let dir = if c.side ^ p.stop { "above" } else { "below" };
            let stop = m.price(p.price);
            (
                format!("Price {dir} {stop}"),
                stop,
                c.lots.is_none(),
                children(b, &user, c, m),
            )
        }
        Trigger::Trailing(_, p) => {
            let (label, stop) = trail(c, p, m);
            (label, stop, false, vec![])
        }
    };
    let size = m.lots(c.lots.unwrap_or(0));
    Row {
        coin: m.symbol.clone(),
        condition,
        children,
        name: kind(c.kind),
        price: m.price(c.price),
        size,
        id,
        time: c.millis,
        stop,
        original: size,
        side: c.side,
        active: true,
        position,
        reduce: c.reduce,
        client: c.client,
        tif: 5,
    }
}
