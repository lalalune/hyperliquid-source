//! Copies 4 and 5. Adapted from RE-006-i3915-mid-builders/mid.rs (MIT).
//! Standalone codegen probe. Only tests link the model and recorder.
#[cfg(test)]
#[allow(dead_code)]
#[path = "../src/lib.rs"]
mod model;

use std::{mem::MaybeUninit, num::NonZeroU64};
/// Node error envelope: 0x70 bytes, 16-aligned, `u16` tag. Only the tags used here are modelled.
#[repr(u16)]
pub enum L1Err {
    Pad([u128; 6]) = 0,
    Msg1(String) = 1,
    List2(Vec<String>) = 2,
    Dyn3(Box<dyn core::any::Any + Send>) = 3,
    Msg4(String) = 4,
    List5(Vec<String>) = 5,
    Dyn6(Box<dyn core::any::Any + Send>) = 6,
    UnknownPdi = 0x156,
    Last = 0x1a1,
}
const _: [(); 0x70] = [(); size_of::<Result<u64, L1Err>>()];

impl core::fmt::Debug for L1Err {
    #[inline(never)]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("L1Err")
    }
}

/// Clock at exchange `+0x60`: packed date, seconds, nanoseconds.
#[derive(Clone, Copy)]
pub struct Clock {
    date: i32,
    seconds: u32,
    nanos: u32,
}

impl Clock {
    /// Days from the common era of a date packed as year, ordinal and flags.
    fn days(self) -> i32 {
        let mut year = (self.date >> 13) - 1;
        let mut days = 0;
        if year < 0 {
            let excess = 1 + (-year) / 400;
            year += excess * 400;
            days -= excess * 146_097;
        }
        let century = year / 100;
        days += ((year * 1461) >> 2) - century + (century >> 2);
        days + ((self.date as u32 >> 4) & 0x1ff) as i32
    }

    #[inline]
    fn subsec_millis(self) -> u32 {
        self.nanos / 1_000_000
    }

    #[inline]
    fn timestamp(self) -> i64 {
        (self.days() as i64 - 719_163) * 86_400 + self.seconds as i64
    }

    #[inline]
    fn timestamp_millis(self) -> i64 {
        let as_ms = self.timestamp() * 1000;
        as_ms + self.subsec_millis() as i64
    }

    #[inline]
    fn millis(self) -> u64 {
        self.timestamp_millis().max(0) as u64
    }
}

/// Tag 1 carries the size in base units.
#[repr(C, u64)]
pub enum Size {
    Other = 0,
    Base(u64) = 1,
}

#[repr(C)]
pub struct Tail {
    pub cause: u64,
    pub raw_50: MaybeUninit<u64>,
    pub extra: Option<(Vec<[u64; 4]>, [u64; 4])>,
    pub limit_px: u64,
    pub time: u64,
    pub flag_a0: bool,
    pub cloid: Option<[u8; 16]>,
    pub byte_b2: u8,
}
#[repr(C)]
pub struct Links {
    pub opt_10: MaybeUninit<Option<u64>>,
    pub opt_20: MaybeUninit<Option<u64>>,
    pub children: Vec<u64>,
}
/// Preserve opaque optional payloads without assigning them a domain type.
pub struct UserOrder {
    pub links: Links,
    pub sz: Size,
    pub tail: Tail,
    pub user: [u8; 20],
    pub byte_dc: u8,
    pub prio: MaybeUninit<Option<u64>>,
}
const _: () = assert!(
    core::mem::offset_of!(UserOrder, sz) == 0
        && core::mem::offset_of!(UserOrder, links) == 16
        && core::mem::offset_of!(UserOrder, tail) == 0x48
);
const _: () = assert!(
    size_of::<UserOrder>() == 0xe0
        && core::mem::offset_of!(UserOrder, prio) == 0xb8
        && core::mem::offset_of!(UserOrder, user) == 0xc8
        && core::mem::offset_of!(UserOrder, byte_dc) == 0xdc
);

const MAP_OFFSET: usize = 0x7c0;
#[repr(C)]
pub struct Ex([u64; 12], Clock, [u8; MAP_OFFSET - 108], Vec<Meta>);
#[repr(C)]
pub struct Book([u64; 21], PairSource, usize, u64);
#[repr(transparent)]
pub struct PairSource([u64; 13]);
#[repr(transparent)]
pub struct Meta([u64; 162]);
#[repr(C)]
pub struct Placed(Vec<u64>, [u64; 8]);
/// Only the observed no-price niche is named.
pub enum Reject {
    Text(String),
    E0,
    E1,
    E2,
    E3,
    E4,
    E5,
    E6,
    E7,
    E8,
    E9,
    NoPair,
}
pub type Out = Result<Placed, Reject>;
#[repr(transparent)]
pub struct Event([u64; 87]);
#[cfg(not(test))]
unsafe extern "Rust" {
    fn read_pair(b: &PairSource) -> [u64; 4];
    fn get_tick(m: &Meta, asset: usize, price: u64) -> NonZeroU64;
    fn write(b: &mut Book, o: UserOrder, p: Option<u32>, ex: &Ex, j: &mut Vec<Event>) -> Out;
}
#[inline(never)]
pub fn pair(b: &PairSource) -> [u64; 4] {
    unsafe { read_pair(b) }
}
#[inline(never)]
pub fn tick(m: &Meta, asset: usize, price: u64) -> NonZeroU64 {
    unsafe { get_tick(m, asset, price) }
}
#[inline(never)]
pub fn insert(b: &mut Book, o: UserOrder, p: Option<u32>, ex: &Ex, j: &mut Vec<Event>) -> Out {
    unsafe { write(b, o, p, ex, j) }
}
#[unsafe(no_mangle)]
/// Construct and submit a midpoint order across three unresolved Rust call edges.
pub fn build_order(
    book: &mut Book,
    user: [u8; 20],
    side: bool,
    sz: u64,
    ex: &Ex,
    j: &mut Vec<Event>,
) -> Out {
    let asset = book.2;
    let meta = ex.3.get(asset / 10000).ok_or(L1Err::UnknownPdi).unwrap();
    let [a, b, ..] = pair(&book.1);
    let bad = (a == 0) | (b == 0);
    let mid = a.midpoint(b);
    let x = if bad { Err(()) } else { Ok(mid) };
    let mid = valid_mid(x).map_err(|_| Reject::NoPair)?;
    let val = mid as f64;
    let factor = if cfg!(wide) {
        if !side { 1.2 } else { 0.8 }
    } else if !side {
        1.03
    } else {
        0.97
    };
    let x = (factor * val).round().max(0.);
    let price = ((if !x.is_finite() {
        0.
    } else if x > u64::MAX as f64 {
        u64::MAX as f64
    } else {
        x
    }) as u64)
        .max(1);
    let tick = tick(meta, asset, price).get();
    let q = price / tick;
    let q = if !side { q } else { q.saturating_add(1) };
    let px = q.checked_mul(tick).map(|x| x.max(1)).unwrap_or(u64::MAX);
    let order = UserOrder {
        links: Links {
            opt_10: MaybeUninit::new(None),
            opt_20: MaybeUninit::new(None),
            children: Vec::new(),
        },
        sz: Size::Base(sz),
        tail: Tail {
            cause: if cfg!(wide) { 1 } else { 6 },
            raw_50: MaybeUninit::uninit(),
            extra: None,
            limit_px: px,
            time: ex.1.millis(),
            flag_a0: true,
            cloid: None,
            byte_b2: side as u8,
        },
        user,
        byte_dc: if cfg!(wide) { 4 } else { 1 },
        prio: MaybeUninit::new(None),
    };

    insert(book, order, None, ex, j)
}

#[inline]
fn valid_mid(x: Result<u64, ()>) -> Result<u64, ()> {
    match x {
        Ok(v) if v != 0 => Ok(v),
        _ => Err(()),
    }
}

#[cfg(test)]
use tests::{get_tick, read_pair, write};

#[cfg(test)]
mod tests {
    use super::*;
    pub(super) unsafe fn read_pair(b: &PairSource) -> [u64; 4] {
        [b.0[0], b.0[1], 0, 0]
    }
    pub(super) unsafe fn get_tick(m: &Meta, asset: usize, price: u64) -> NonZeroU64 {
        // Only the valid-row rule from RE-014 is needed in this test double.
        assert_eq!(asset / 10000, m.0[0] as usize);
        NonZeroU64::new(model::tick_size(price, m.0[1] as u8).unwrap()).unwrap()
    }
    pub(super) unsafe fn write(
        _: &mut Book,
        o: UserOrder,
        p: Option<u32>,
        _: &Ex,
        j: &mut Vec<Event>,
    ) -> Out {
        assert!(
            p.is_none()
                && o.links.children.is_empty()
                && o.tail.extra.is_none()
                && o.tail.cloid.is_none()
        );
        assert!(matches!(o.sz, Size::Base(123)) && o.tail.flag_a0);

        assert_eq!(
            (o.tail.cause, o.byte_dc),
            if cfg!(wide) { (1, 4) } else { (6, 1) }
        );
        let mut row = Event([0; 87]);
        row.0[..3].copy_from_slice(&[o.tail.limit_px, o.tail.time, o.tail.byte_b2 as u64]);
        row.0[3..23].copy_from_slice(&o.user.map(u64::from));
        j.push(row);
        Ok(Placed(Vec::new(), [0; 8]))
    }
    fn fixture() -> (Book, Ex) {
        let time = Clock {
            date: (1970 << 13) | 16,
            seconds: 1,
            nanos: 999_999_999,
        };
        (
            Book([0; 21], PairSource([0; 13]), 0, 0),
            Ex([0; 12], time, [0; MAP_OFFSET - 108], vec![Meta([0; 162])]),
        )
    }

    #[test]
    fn caller_bytes_at_both_store_boundaries() {
        let (mut book, ex) = fixture();
        book.1.0[..2].fill(100);
        for index in 0..20 {
            let mut user = [0; 20];
            user[index] = 0xff;
            let input = model::Inputs {
                copy: 4 + usize::from(cfg!(wide)),
                bid: 100,
                ask: 100,
                side: 0,
                size: 123,
                asset: 0,
                decimals: 0,
                markets: 1,
                market_dex: 0,
                assets: 1,
                time: model::PackedTime {
                    year_ordinal: ex.1.date as u32,
                    seconds: 1,
                    nanos: ex.1.nanos,
                },
            };
            let model::Outcome::Insert { record, limit, .. } =
                model::build_for_user(input, user).unwrap()
            else {
                panic!()
            };
            let mut events = vec![];
            assert!(build_order(&mut book, user, false, 123, &ex, &mut events).is_ok());
            assert_eq!(record[0xc8..0xdc], user);
            assert_eq!(record[0xdc], if cfg!(wide) { 4 } else { 1 });
            assert_eq!(events[0].0[0], limit);
            assert_eq!(&events[0].0[3..23], &user.map(u64::from));
        }
    }

    #[test]
    fn target_limits_and_missing_pairs() {
        let variant = 4 + usize::from(cfg!(wide));
        let mut covered = [0, 0];
        for line in include_str!("../builder_cases.tsv").lines().skip(1) {
            let c: Vec<_> = line.split('\t').collect();
            if c[0].parse::<usize>().unwrap() != variant || c[12].starts_with("panic") {
                continue;
            }
            let (mut b, mut ex) = fixture();
            b.1.0[0] = u64::from_str_radix(&c[3][2..], 16).unwrap();
            b.1.0[1] = u64::from_str_radix(&c[4][2..], 16).unwrap();
            b.2 = c[6].parse().unwrap();
            let side = u64::from_str_radix(&c[5][2..], 16).unwrap() as u8 != 0;
            ex.3.resize_with(c[8].parse().unwrap(), || Meta([0; 162]));
            let row = &mut ex.3[b.2 / 10000];
            row.0[0] = c[9].parse().unwrap();
            row.0[1] = c[7].parse().unwrap();
            let mut events = Vec::new();
            let r = build_order(&mut b, [0x5a; 20], side, 123, &ex, &mut events);
            match c[12] {
                "insert" => {
                    assert!(r.is_ok());
                    assert_eq!(events.len(), 1);
                    assert_eq!(
                        &events[0].0[..3],
                        &[c[13].parse().unwrap(), 1999, side as u64],
                        "{line}"
                    );
                    covered[0] += 1;
                }
                "no price" => {
                    assert!(matches!(r, Err(Reject::NoPair)) && events.is_empty());
                    covered[1] += 1;
                }
                _ => panic!("unexpected fixture"),
            }
        }
        assert_eq!(covered, [1121, 6]);
    }
    #[test]
    #[should_panic(expected = "L1Err")]
    fn metadata_before_pair() {
        let (mut b, ex) = fixture();
        b.2 = 10_000;
        let _ = build_order(&mut b, [0; 20], false, 0, &ex, &mut vec![]);
    }
    #[test]
    fn clock_and_offsets() {
        let (_, ex) = fixture();
        assert_eq!(ex.1.millis(), 1999);
        assert_eq!(
            Clock {
                date: (1969 << 13) | (365 << 4),
                seconds: 86_399,
                nanos: 999_999_999
            }
            .millis(),
            0
        );
        assert_eq!(core::mem::offset_of!(Ex, 3), MAP_OFFSET);
        assert_eq!(core::mem::offset_of!(Book, 2), 0x110);
        assert_eq!(core::mem::offset_of!(Tail, limit_px), 0x48);
        assert_eq!(core::mem::offset_of!(Tail, time), 0x50);
        assert_eq!(core::mem::offset_of!(Tail, byte_b2), 0x6a);
    }
}
