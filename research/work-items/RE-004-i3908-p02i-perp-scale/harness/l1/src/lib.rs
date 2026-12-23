//! Layout model of node #115 0x50e9eb0 (perp twin of 0x50ea210). Field names are provisional.
use std::cell::Cell;
type Buffer = Option<Vec<[u64; 4]>>;
#[repr(u64)]
pub enum Sub {
    A([u64; 4], Buffer, [u64; 9]),
    B([u64; 4], Buffer, [u64; 9]),
}
#[repr(C)]
pub struct Rec {
    balance: Option<i64>,
    start: [u64; 4],
    fields: Fields,
    pad: [u64; 4],
    id: u64,
    address: [u8; 20],
    key: [u8; 17],
}
#[allow(dead_code)] // Ownership is observable via drop glue.
pub struct Fields {
    first: Buffer,
    extra: Option<Sub>,
}
#[repr(C)]
pub struct Asset {
    prefix: [u8; 29],
    decimals: u8,
    tail: [u8; 2],
}
#[repr(C)]
pub struct Meta {
    assets: Vec<Asset>,
    pad: [u64; 7],
    dex: u64,
}
impl Meta {
    #[inline]
    fn get(&self, asset: u64) -> Option<&Asset> {
        if asset / 10_000 == self.dex {
            self.assets.get((asset % 10_000) as usize)
        } else {
            None
        }
    }
}
#[repr(C)]
pub struct Row {
    pair: [u64; 2],
    amount: f64,
    id: u64,
    address: [u8; 20],
    key: [u8; 17],
}
// One rounding after each multiply, including beyond 10^22.
const POW: [f64; 256] = {
    let mut a = [1.0; 256];
    let mut i = 1;
    while i < 256 {
        a[i] = a[i - 1] * 10.0;
        i += 1;
    }
    a
};

#[inline]
fn to_f64(sz: i64, index: &Cell<u64>, meta: &Meta) -> f64 {
    if sz == 0 {
        return 0.0;
    }
    let asset = meta.get(index.get()).unwrap();
    sz as f64 / POW[asset.decimals as usize]
}
#[inline(never)]
pub fn scale_50e9eb0([a, b]: [Rec; 2], index: &Cell<u64>, meta: &Meta) -> [Row; 2] {
    #[inline]
    fn make(r: Rec, index: &Cell<u64>, meta: &Meta) -> Row {
        let id = r.id;
        let pair = [r.start[0], r.start[1]];
        let amount = r.balance.map_or(0.0, |sz| to_f64(sz, index, meta));
        Row {
            pair,
            amount,
            id,
            address: r.address,
            key: r.key,
        }
    }
    let x = make(a, index, meta);
    let y = make(b, index, meta);
    // Stage both byte-array copies before filling the numeric columns.
    // The direct [x, y] return has a different first-row store schedule.
    fn tail(r: &Row) -> Row {
        Row {
            address: r.address,
            key: r.key,
            pair: [0; 2],
            amount: 0.,
            id: 0,
        }
    }
    let mut out = [tail(&x), tail(&y)];
    out[0].pair = x.pair;
    out[0].amount = x.amount;
    out[0].id = x.id;
    out[1].pair = y.pair;
    out[1].amount = y.amount;
    out[1].id = y.id;
    out
}
const _: () = assert!(std::mem::size_of::<Rec>() == 288 && std::mem::size_of::<Row>() == 72);


/// Keeps the function in the binary without calling it.
pub fn anchor_all() {
    std::hint::black_box(scale_50e9eb0 as fn([Rec; 2], &Cell<u64>, &Meta) -> [Row; 2]);
}
