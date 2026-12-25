//! RE-006 #3915. Common adapter from a consumed spot order to an optional placement.
//! Layouts adapted from the MIT projections in RE-006-i3915-orderbook-core-drops-and-lookup
//! and RE-006-node115-orderbook-spot-system-order-match. Unread payloads stay opaque.
//! The matching engine is an external boundary. Only a test observer is linked here.
#![allow(dead_code)]
#[cfg(not(test))]
mod jem;
use core::mem::size_of;
use std::collections::{BTreeMap, VecDeque};
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub type Fill = [u64; 81];
pub type Book = [u64; 36];
pub type Ctx = u64;
pub type Event = [u64; 89];
use core::num::NonZeroU64;
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Side {
    Bid,
    Ask,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OrderDescription {
    Limit,
    Market,
    TakeProfitMarket,
    TakeProfitLimit,
    StopMarket,
    StopLimit,
    CloseForVaultWithdrawal,
    SpotDustConversion,
    BoleLiquidation,
    TwapSlice(u64),
    TrailingStopMarket,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Oid(pub u64);

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Sz(pub u64);

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Px(pub NonZeroU64);

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time(pub u64);

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Cloid(pub Option<[u8; 16]>);

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SubBuilder {
    pub builder: User,
    pub share: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderBuilderInfo {
    pub builder: User,
    pub fee_rate: u64,
    pub sub_builders: Vec<SubBuilder>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Relationships {
    pub children: Vec<Oid>,
    pub parent: Option<Oid>,
    pub sibling: Option<Oid>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderCore<S = Sz> {
    pub timestamp: Time,
    pub sz: Option<S>,
    pub reduce_only: bool,
    pub relationships: Relationships,
    pub description: OrderDescription,
    pub cloid: Cloid,
    pub builder: Option<OrderBuilderInfo>,
    pub side: Side,
    pub limit_px: Px,
}
#[derive(Clone)]
pub struct UserOrder {
    pub order: OrderCore,
    pub user: User,
    pub byte_dc: u8,
    pub prio: Option<u64>,
}
const _: () = assert!(
    size_of::<UserOrder>() == 0xe0
        && core::mem::offset_of!(UserOrder, prio) == 0xb8
        && core::mem::offset_of!(UserOrder, user) == 0xc8
        && core::mem::offset_of!(UserOrder, byte_dc) == 0xdc
);

/// Error projection reused for its owned buffer layout. The text index and
/// other payloads are placeholders. This adapter tests only the outer niche.
pub enum OrderError {
    V0(u64),
    V1(u64),
    V2(u64),
    V3(u64),
    V4(u64),
    V5(u64),
    V6(u64),
    V7(u64),
    V8(u64),
    V9(u64),
    V10(u64),
    V11(u64),
    V12(u64),
    Text(String, u64),
    V14(u64),
    V15(u64),
    V16(u64),
    V17(u64),
    V18(u64),
    V19(u64),
    V20(u64),
    V21(u64),
    V22(u64),
    V23(u64),
    V24(u64),
    V25(u64),
    V26(u64),
}
const _: [(); 0x20] = [(); size_of::<Result<(u64, u64), OrderError>>()];

/// Result of a book insertion (0x58 B): the fills, a map, and the word returned to the caller.
#[repr(C)]
pub struct Placed {
    pub fills: Vec<Fill>,
    pub touched: L1Map<u64, (u64, Vec<u64>, u64)>,
    pub word_38: u64,
    cloid: Cloid,
    flag: bool,
}
const _: [(); 0x58] = [(); size_of::<Placed>()];

#[cfg(not(test))]
unsafe extern "Rust" {
    fn match_spot(
        book: &Book,
        order: UserOrder,
        px: Option<u64>,
        ctx: &Ctx,
        events: &mut Vec<Event>,
    ) -> Result<Placed, OrderError>;
}
#[inline(never)]
unsafe fn place(
    book: &Book,
    order: UserOrder,
    px: Option<u64>,
    ctx: &Ctx,
    events: &mut Vec<Event>,
) -> Result<Placed, OrderError> {
    unsafe { match_spot(book, order, px, ctx, events) }
}
#[no_mangle]
pub fn callback(
) -> unsafe fn(&Book, UserOrder, Option<u64>, &Ctx, &mut Vec<Event>) -> Result<Placed, OrderError> {
    place
}
#[no_mangle]
/// # Safety
/// The build must supply the projected Rust matching ABI.
pub unsafe fn submit(
    order: UserOrder,
    book: &Book,
    ctx: &Ctx,
    events: &mut Vec<Event>,
) -> Option<Placed> {
    match unsafe { place(book, order.clone(), None, ctx, events) } {
        Ok(p) => Some(p),
        Err(_e) => None,
    }
}
#[cfg(test)]
use tests::match_spot;

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::offset_of;

    #[test]
    fn projected_layout() {
        assert_eq!(size_of::<OrderCore>(), 0xb8);
        assert_eq!(offset_of!(OrderCore, sz), 0);
        assert_eq!(
            offset_of!(OrderCore, relationships) + offset_of!(Relationships, children),
            0x30
        );
        assert_eq!(offset_of!(OrderCore, description), 0x48);
        assert_eq!(offset_of!(OrderCore, builder), 0x58);
        assert_eq!(offset_of!(OrderBuilderInfo, sub_builders), 0);
        assert_eq!(size_of::<SubBuilder>(), 32);
        assert_eq!(offset_of!(OrderCore, limit_px), 0x90);
        assert_eq!(offset_of!(OrderCore, timestamp), 0x98);
        assert_eq!(offset_of!(OrderCore, reduce_only), 0xa0);
        assert_eq!(offset_of!(OrderCore, cloid), 0xa1);
        assert_eq!(offset_of!(OrderCore, side), 0xb2);
        assert_eq!(size_of::<Result<Placed, OrderError>>(), 88);
        assert_eq!(size_of::<Option<Placed>>(), 88);
        assert_eq!(offset_of!(Placed, word_38), 0x38);
        assert_eq!(offset_of!(Placed, cloid), 0x40);
        assert_eq!(offset_of!(Placed, flag), 0x51);
        let result: Result<Placed, OrderError> =
            Err(OrderError::Text(String::with_capacity(24), 3));
        // Only the initialized outer niche and String capacity are read.
        let first = unsafe { std::ptr::from_ref(&result).cast::<[u64; 2]>().read() };
        assert_eq!(first[0], 1 << 63);
        assert!(first[1] >= 24 && first[1] < 1 << 63);
    }

    fn order(n: usize, b: Option<usize>) -> UserOrder {
        let builder = b.map(|count| OrderBuilderInfo {
            builder: User([3; 20]),
            fee_rate: 6,
            sub_builders: (0..count)
                .map(|i| SubBuilder {
                    builder: User([i as u8; 20]),
                    share: i as u64 + 1,
                })
                .collect(),
        });
        UserOrder {
            order: OrderCore {
                timestamp: Time(17),
                sz: Some(Sz(3)),
                reduce_only: true,
                relationships: Relationships {
                    children: (0..n).map(|i| Oid(i as u64)).collect(),
                    parent: None,
                    sibling: Some(Oid(77)),
                },
                description: OrderDescription::TwapSlice(5),
                cloid: Cloid(Some([1; 16])),
                builder,
                side: Side::Ask,
                limit_px: Px(NonZeroU64::MAX),
            },
            user: User([0xfe; 20]),
            byte_dc: 1,
            prio: Some(u64::MAX),
        }
    }

    // The synthetic book carries the original allocation addresses. The adapter
    // must pass disjoint copies and forward all other tested fields unchanged.
    pub(super) unsafe fn match_spot(
        book: &Book,
        copy: UserOrder,
        px: Option<u64>,
        ctx: &Ctx,
        events: &mut Vec<Event>,
    ) -> Result<Placed, OrderError> {
        assert_eq!(*ctx, 42);
        assert!(px.is_none());
        let n = book[1] as usize;
        let b = (book[2] != u64::MAX).then_some(book[2] as usize);
        let expected = order(n, b);
        assert_eq!(copy.order, expected.order);
        assert_eq!(copy.user, expected.user);
        assert_eq!(copy.byte_dc, expected.byte_dc);
        assert_eq!(copy.prio, expected.prio);
        if n != 0 {
            assert_ne!(book[3], copy.order.relationships.children.as_ptr() as u64);
        }
        if b.is_some_and(|k| k != 0) {
            assert_ne!(
                book[4],
                copy.order.builder.as_ref().unwrap().sub_builders.as_ptr() as u64
            );
        }
        events.push([8; 89]);
        match book[0] {
            0 => Ok(Placed {
                fills: vec![[77; 81]],
                touched: L1Map::Large(BTreeMap::new()),
                word_38: 91,
                cloid: copy.order.cloid,
                flag: true,
            }),
            1 => Err(OrderError::V26(51)),
            2 => Err(OrderError::Text(String::new(), 29)),
            3 => Err(OrderError::Text("error".repeat(500), 19)),
            _ => panic!("synthetic engine unwind"),
        }
    }
    fn run(n: usize, b: Option<usize>, mode: u64) -> Option<Placed> {
        let o = order(n, b);
        let mut book = [0; 36];
        book[0] = mode;
        book[1] = n as u64;
        book[2] = b.map_or(u64::MAX, |v| v as u64);
        book[3] = o.order.relationships.children.as_ptr() as u64;
        book[4] = o
            .order
            .builder
            .as_ref()
            .map_or(0, |x| x.sub_builders.as_ptr() as u64);
        let mut events = vec![[7; 89]];
        let result = unsafe { submit(o, &book, &42, &mut events) };
        assert_eq!(events, [[7; 89], [8; 89]]);
        result
    }
    #[test]
    fn copies_and_moves_the_placement() {
        for n in [0, 1, 25] {
            for b in [None, Some(0), Some(1), Some(14)] {
                let result = run(n, b, 0).unwrap();
                assert_eq!(result.word_38, 91);
                assert_eq!(result.fills, [[77; 81]]);
                assert_eq!(result.cloid, Cloid(Some([1; 16])));
                assert!(result.flag && matches!(result.touched, L1Map::Large(_)));
            }
        }
    }
    #[test]
    fn absent_empty_and_owned_error_storage() {
        for mode in 1..=3 {
            assert!(run(4, Some(2), mode).is_none());
            assert!(run(0, None, mode).is_none());
        }
    }
    #[test]
    #[should_panic(expected = "synthetic engine unwind")]
    fn propagates_engine_unwind() {
        run(11, Some(2), 4);
    }
}
