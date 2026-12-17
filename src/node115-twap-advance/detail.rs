//! TWAP detail and start handoff for the 696 and 712 byte event layouts.
#[path = "wide.rs"]
pub mod wide;
use crate::{Moment, Tracker, start};

#[path = "../node115-packed-millis/lib.rs"]
mod packed_millis;

#[derive(Debug, Clone, Copy)]
pub struct Asset<'a> {
    pub name: &'a [u8],
    pub decimals: u8,
}

#[derive(Debug, Clone, Copy)]
pub struct Market<'a> {
    pub group: u64,
    pub assets: &'a [Asset<'a>],
}

#[derive(Debug, Clone, Copy)]
pub struct Request {
    pub asset: u64,
    pub total: u64,
    pub duration: f64,
    pub price: u64,
    /// Order bytes 32 through 34 in storage order.
    pub flags: [u8; 3],
    pub user: [u8; 20],
    pub id: u64,
    pub due: Moment,
    /// Packed date, seconds and nanos retained separately from the due key.
    pub time: [u32; 3],
}

#[derive(Debug, PartialEq)]
pub struct Detail {
    pub price: Option<f64>,
    pub name: Vec<u8>,
    pub marker: u8,
    pub total: f64,
    pub filled: f64,
    pub value: f64,
    pub minutes: u64,
    pub millis: u64,
    pub user: [u8; 20],
    pub flags: [u8; 3],
}

#[derive(Debug, PartialEq)]
pub struct Started {
    pub tag: u64,
    pub detail: Detail,
    pub status: u64,
    pub id: u64,
    pub time: [u32; 3],
    pub user: [u8; 20],
}

/// Recoverable representation of the two observed divergent paths.
#[derive(Debug, PartialEq, Eq)]
pub enum DetailError {
    MissingAsset,
    PricePrecision,
}

// Repeated binary64 multiplication matches all 256 entries at 0x91b7c0.
const SCALE: [f64; 256] = {
    let mut scale = [1.; 256];
    let mut i = 1;
    while i < scale.len() {
        scale[i] = scale[i - 1] * 10.;
        i += 1;
    }
    scale
};

/// Project the order words at +48 and +56 along with the start parameters.
/// The payload of an absent price is deliberately unspecified.
pub fn describe(
    market: Market<'_>,
    request: &Request,
    millis: u64,
    filled: u64,
    value: u64,
) -> Result<Detail, DetailError> {
    let asset = (request.asset / 10_000 == market.group)
        .then(|| market.assets.get((request.asset % 10_000) as usize))
        .flatten();
    if asset.is_none() && (request.total | filled | request.price) != 0 {
        return Err(DetailError::MissingAsset);
    }
    let decimals = asset.map_or(0, |a| usize::from(a.decimals));
    let price = if request.price == 0 {
        None
    } else {
        let exponent = 6usize
            .checked_sub(decimals)
            .ok_or(DetailError::PricePrecision)?;
        Some(request.price as f64 / SCALE[exponent])
    };
    let ms = (request.duration * 1000.).round();
    Ok(Detail {
        price,
        name: asset.map_or_else(Vec::new, |a| a.name.to_vec()),
        marker: 2,
        total: request.total as f64 / SCALE[decimals],
        filled: filled as f64 / SCALE[decimals],
        value: value as f64 / 1_000_000.,
        minutes: if ms.is_finite() {
            ms as u64 / 60_000
        } else {
            0
        },
        millis,
        user: request.user,
        flags: [request.flags[2], request.flags[0], request.flags[1]],
    })
}

/// Convert the event timestamp independently of the due key. Detail
/// failures precede append, queue insertion and replacement of an old ID.
pub fn start_with_event(
    tracker: &mut Tracker,
    events: &mut Vec<Started>,
    market: Market<'_>,
    request: Request,
) -> Result<(), DetailError> {
    let [date, seconds, nanos] = request.time;
    let millis = packed_millis::convert(date, seconds, nanos).clamped;
    let detail = describe(market, &request, millis, 0, 0)?;
    append(tracker, events, request, detail);
    Ok(())
}

fn append(tracker: &mut Tracker, events: &mut Vec<Started>, request: Request, detail: Detail) {
    events.push(Started {
        tag: 4,
        detail,
        status: 1 << 63,
        id: request.id,
        time: request.time,
        user: request.user,
    });
    start(
        tracker,
        request.user,
        request.id,
        request.total,
        request.duration,
        request.due,
    );
}
