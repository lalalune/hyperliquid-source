//! `save_l4_snapshots.rs` snapshot routing, row ordering and file format (node #115).
//!
//! Grounded in the wrapper pair `0x273bb10`/`0x273bd20`, the container builder
//! `0x2daff70`, the order producers `0x22b6490`/`0x22b6cd0`/`0x22b7510`/`0x22b7d50`, their
//! keyed insert `0x2dc2a60` and the writer `0x26a4970`.
//! The value types stored in each row and the MessagePack encoding are unresolved.

use std::collections::{BTreeMap, VecDeque};
use std::path::Path;

use crate::response::L4SnapshotOptions;

/// Names longer than this return the error variant with tag 344 (`cmp rax, 0x65; jae`).
pub const MAX_NAME_BYTES: usize = 100;
/// Deduplicated rows stay in a deque up to this count (`cmp rdx, 0x40; jbe`).
pub const MAX_SMALL_ROWS: usize = 64;
/// An insert into a map holding fewer rows than this first returns it to a deque (`cmp rax, 0x20`).
pub const MIN_LARGE_ROWS: usize = 32;
/// Perp asset ids are `dex index * 10_000 + position` (`mov eax, 0x2710; mul`).
pub const DEX_ASSET_STRIDE: usize = 10_000;

/// Request for order rows. `None` in place of a selection saves the per-address map.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrderSelection {
    /// One named book, or every book when absent.
    pub name: Option<String>,
    pub options: L4SnapshotOptions,
    /// Third flag: picks the 176-byte row producer over the 168-byte one. Meaning unresolved.
    pub wide_rows: bool,
}

/// Producer chosen by the wrapper.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Producer {
    /// Rows keyed by 20-byte address, collected from the state's contiguous list.
    ByAddress,
    /// Order rows through the 168-byte row adapter.
    Orders,
    /// Order rows through the 176-byte row adapter.
    WideOrders,
}

#[must_use]
pub fn producer(selection: Option<&OrderSelection>) -> Producer {
    match selection {
        None => Producer::ByAddress,
        Some(OrderSelection { wide_rows: true, .. }) => Producer::WideOrders,
        Some(_) => Producer::Orders,
    }
}

/// Whether the order producer accepts this name length.
#[must_use]
pub fn name_is_accepted(name: &str) -> bool {
    name.len() <= MAX_NAME_BYTES
}

/// Payload shape: the bare rows, or a pair led by the state height.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Payload<T> {
    Rows(T),
    AtHeight(u64, T),
}

#[must_use]
pub fn payload<T>(rows: T, state_height: u64, with_height: bool) -> Payload<T> {
    if with_height {
        Payload::AtHeight(state_height, rows)
    } else {
        Payload::Rows(rows)
    }
}

/// Key-ordered rows in the two container forms the node builds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SortedRows<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> SortedRows<K, V> {
    /// Stable sort by key, keep the last of each equal run, then choose the container.
    #[must_use]
    pub fn new(mut rows: Vec<(K, V)>) -> Self {
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows.dedup_by(|current, kept| {
            let equal = current.0 == kept.0;
            if equal {
                std::mem::swap(current, kept);
            }
            equal
        });
        if rows.len() > MAX_SMALL_ROWS {
            Self::Large(rows.into_iter().collect())
        } else {
            let mut rows = VecDeque::from(rows);
            rows.shrink_to_fit();
            Self::Small(rows)
        }
    }

    /// Insert or replace one row, returning the replaced value. The container form is
    /// settled before the write, so only a new key can move 64 deque rows into a map.
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        if let Self::Large(map) = self {
            if map.len() < MIN_LARGE_ROWS {
                *self = Self::Small(std::mem::take(map).into_iter().collect());
            }
        }
        if let Self::Small(rows) = self {
            match rows.binary_search_by(|row| row.0.cmp(&key)) {
                Ok(at) => return Some(std::mem::replace(&mut rows[at].1, value)),
                Err(at) if rows.len() < MAX_SMALL_ROWS => {
                    rows.insert(at, (key, value));
                    return None;
                }
                Err(_) => *self = Self::Large(std::mem::take(rows).into_iter().collect()),
            }
        }
        match self {
            Self::Large(map) => map.insert(key, value),
            Self::Small(_) => unreachable!("small rows return above"),
        }
    }
}

/// Book identifier, in the order the producers visit them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Asset {
    Perp(usize),
    Spot(usize),
}

/// Every book of one market: each dex's universe in list order, then every spot position.
/// `dexes` yields `(dex index, universe length)`.
///
/// # Panics
/// On overflow of a perp id, as the node does.
pub fn all_assets(
    dexes: impl IntoIterator<Item = (usize, usize)>,
    spot_len: usize,
) -> impl Iterator<Item = Asset> {
    let perp = |(index, len): (usize, usize)| {
        (0..len).map(move |i| {
            let base = index.checked_mul(DEX_ASSET_STRIDE).expect("perp asset id overflow");
            Asset::Perp(base.checked_add(i).expect("perp asset id overflow"))
        })
    };
    dexes.into_iter().flat_map(perp).chain((0..spot_len).map(Asset::Spot))
}

/// One order, led by its user only when users were requested.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OrderRow<A, T> {
    WithUser(A, T),
    Bare(T),
}

/// One book's orders. Trigger orders are present only when requested.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BookRows<R> {
    WithTriggers { levels: [Vec<R>; 2], triggers: Vec<R> },
    Levels([Vec<R>; 2]),
}

/// A book's resting orders by side and its trigger orders, each `(user, order)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Book<A, T> {
    pub levels: [Vec<(A, T)>; 2],
    pub triggers: Vec<(A, T)>,
}

#[must_use]
pub fn book_rows<A, T, U>(
    book: Book<A, T>,
    options: &L4SnapshotOptions,
    mut adapt: impl FnMut(T) -> U,
) -> BookRows<OrderRow<A, U>> {
    let mut rows = |orders: Vec<(A, T)>| -> Vec<OrderRow<A, U>> {
        let row = |(user, order)| match options.include_users {
            true => OrderRow::WithUser(user, adapt(order)),
            false => OrderRow::Bare(adapt(order)),
        };
        orders.into_iter().map(row).collect()
    };
    let levels = book.levels.map(&mut rows);
    if options.include_trigger_orders {
        BookRows::WithTriggers { levels, triggers: rows(book.triggers) }
    } else {
        BookRows::Levels(levels)
    }
}

/// Books the producers write, keyed by book name. `None` means nothing is written: an
/// overlong or unknown name is dropped without reporting an error to the wrapper.
pub fn collect_books<R>(
    name: Option<&str>,
    every: impl IntoIterator<Item = Asset>,
    lookup: impl FnOnce(&str) -> Option<Asset>,
    mut book: impl FnMut(Asset) -> (String, BookRows<R>),
) -> Option<SortedRows<String, BookRows<R>>> {
    let assets = match name {
        None => every.into_iter().collect(),
        Some(name) if name_is_accepted(name) => vec![lookup(name)?],
        Some(_) => return None,
    };
    let mut books = SortedRows::Small(VecDeque::new());
    for asset in assets {
        let (name, rows) = book(asset);
        books.insert(name, rows);
    }
    Some(books)
}

/// Action the writer takes for an output path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileFormat {
    /// `/dev/null`: success without serializing or writing.
    Discard,
    /// Extension equal to `rmp`, ignoring ASCII case.
    Rmp,
    Json,
}

#[must_use]
pub fn file_format(path: &str) -> FileFormat {
    if path == "/dev/null" {
        return FileFormat::Discard;
    }
    match Path::new(path).extension() {
        Some(ext) if ext.eq_ignore_ascii_case("rmp") => FileFormat::Rmp,
        _ => FileFormat::Json,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> [u8; 20] {
        let mut k = [0; 20];
        k[19] = n;
        k
    }

    #[test]
    fn selection_routes_to_the_observed_producer() {
        let mut s = OrderSelection { name: None, options: L4SnapshotOptions::default(), wide_rows: false };
        assert_eq!(producer(None), Producer::ByAddress);
        assert_eq!(producer(Some(&s)), Producer::Orders);
        s.wide_rows = true;
        assert_eq!(producer(Some(&s)), Producer::WideOrders);
    }

    #[test]
    fn name_limit_is_bytes_and_inclusive() {
        assert!(name_is_accepted(&"x".repeat(100)));
        assert!(!name_is_accepted(&"x".repeat(101)));
        assert!(!name_is_accepted(&"é".repeat(51)));
    }

    #[test]
    fn height_leads_the_pair_only_when_requested() {
        assert_eq!(payload("r", 7, true), Payload::AtHeight(7, "r"));
        assert_eq!(payload("r", 7, false), Payload::Rows("r"));
    }

    #[test]
    fn last_duplicate_wins_in_address_order() {
        let rows = vec![(key(2), 'a'), (key(1), 'b'), (key(2), 'c'), (key(2), 'd')];
        assert_eq!(SortedRows::new(rows), SortedRows::Small(VecDeque::from([(key(1), 'b'), (key(2), 'd')])));
        // Order is bytewise from the first byte, not little-endian.
        let (mut hi, lo) = ([0; 20], key(255));
        hi[0] = 1;
        assert_eq!(SortedRows::new(vec![(hi, 0), (lo, 1)]), SortedRows::Small(VecDeque::from([(lo, 1), (hi, 0)])));
    }

    #[test]
    fn container_switches_after_64_unique_rows() {
        let rows = |n: u8| (0..n).map(|i| (key(i), i)).collect::<Vec<_>>();
        assert!(matches!(SortedRows::new(rows(64)), SortedRows::Small(d) if d.len() == 64));
        assert!(matches!(SortedRows::new(rows(65)), SortedRows::Large(m) if m.len() == 65));
        let mut dup = rows(64);
        dup.extend(rows(64));
        assert!(matches!(SortedRows::new(dup), SortedRows::Small(d) if d.len() == 64));
    }

    #[test]
    fn path_selects_format() {
        for (path, want) in [
            ("/dev/null", FileFormat::Discard),
            ("/dev/null/", FileFormat::Json),
            ("out/a.rmp", FileFormat::Rmp),
            ("out/a.RmP", FileFormat::Rmp),
            ("out/.rmp", FileFormat::Json),
            ("out/a.rmp.json", FileFormat::Json),
            ("out/a.rmpx", FileFormat::Json),
            ("", FileFormat::Json),
        ] {
            assert_eq!(file_format(path), want, "{path}");
        }
    }

    #[test]
    fn insert_moves_between_containers_at_the_observed_counts() {
        let mut rows = SortedRows::new((0..64).map(|i| (i, i)).collect());
        assert_eq!(rows.insert(63, 100), Some(63));
        assert!(matches!(&rows, SortedRows::Small(d) if d.len() == 64));
        assert_eq!(rows.insert(64, 64), None);
        assert!(matches!(&rows, SortedRows::Large(m) if m.len() == 65 && m[&63] == 100));

        let large = |n| SortedRows::Large((0..n).map(|i| (i, i)).collect());
        let mut kept = large(32);
        assert_eq!(kept.insert(0, 9), Some(0));
        assert!(matches!(kept, SortedRows::Large(m) if m.len() == 32));
        let mut shrunk = large(31);
        assert_eq!(shrunk.insert(40, 40), None);
        assert!(matches!(shrunk, SortedRows::Small(d) if d.len() == 32 && d[31] == (40, 40)));
    }

    #[test]
    fn assets_are_perps_by_dex_then_spot() {
        let got: Vec<_> = all_assets([(0, 2), (3, 0), (2, 1)], 2).collect();
        assert_eq!(got, [Asset::Perp(0), Asset::Perp(1), Asset::Perp(20_000), Asset::Spot(0), Asset::Spot(1)]);
        assert!(std::panic::catch_unwind(|| all_assets([(usize::MAX, 1)], 0).count()).is_err());
        assert_eq!(all_assets([(usize::MAX, 0)], 0).count(), 0);
    }

    #[test]
    fn flags_select_users_and_triggers() {
        let book = || Book { levels: [vec![('a', 1)], vec![('b', 2)]], triggers: vec![('c', 3)] };
        let options = |include_users, include_trigger_orders| L4SnapshotOptions { include_users, include_trigger_orders };
        use OrderRow::{Bare, WithUser};
        assert_eq!(
            book_rows(book(), &options(true, true), |n| n * 10),
            BookRows::WithTriggers { levels: [vec![WithUser('a', 10)], vec![WithUser('b', 20)]], triggers: vec![WithUser('c', 30)] }
        );
        assert_eq!(book_rows(book(), &options(false, false), |n| n), BookRows::Levels([vec![Bare(1)], vec![Bare(2)]]));
    }

    #[test]
    fn named_book_failures_write_nothing() {
        let run = |name: Option<&str>| {
            collect_books::<u8>(
                name,
                [Asset::Spot(1), Asset::Perp(0), Asset::Spot(1)],
                |name| (name == "BTC").then_some(Asset::Perp(0)),
                |asset| (format!("{asset:?}"), BookRows::Levels([vec![], vec![]])),
            )
        };
        let names = |rows: Option<SortedRows<String, _>>| match rows {
            Some(SortedRows::Small(d)) => Some(d.into_iter().map(|r: (String, BookRows<u8>)| r.0).collect::<Vec<_>>()),
            _ => None,
        };
        assert_eq!(names(run(None)), Some(vec!["Perp(0)".into(), "Spot(1)".into()]));
        assert_eq!(names(run(Some("BTC"))), Some(vec!["Perp(0)".into()]));
        assert_eq!(names(run(Some("ETH"))), None);
        assert_eq!(names(run(Some(&"x".repeat(101)))), None);
    }
}
