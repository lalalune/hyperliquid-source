#![forbid(unsafe_code)]
use std::hint::black_box;

pub mod map;
use map::{Entry, L1Map};
#[derive(Clone, Copy)]
pub enum Leverage {
    Cross(u32),
    Isolated { leverage: u32, raw_usd: i64 },
}

#[repr(C)]
pub struct Info {
    pad: [u64; 3],
    table: u32,
}

#[repr(C)]
pub struct PerpMeta {
    universe: Vec<Info>,
    gap: [u64; 7],
    pdi: usize,
    default: Leverage,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Position {
    leverage: Leverage,
    size: i64,
    opaque: u64,
    funding: [u64; 2],
    extra: u64,
    table: u32,
}

impl Position {
    fn divisor(&self) -> u32 {
        match self.leverage {
            Leverage::Cross(d) | Leverage::Isolated { leverage: d, .. } => d,
        }
    }
}

#[repr(C)]
pub struct Book {
    positions: L1Map<usize, Position>,
    count: u64,
}

#[derive(Default)]
pub struct Sink {
    last: Option<([u8; 20], usize, u32)>,
}

#[repr(C)]
pub struct Context<'a> {
    key: [u8; 20],
    notify: Option<&'a mut Sink>,
}

// Harness boundaries supply a default, count zero crossings and record notifications.
#[inline(never)]
fn default_leverage(asset: usize, state: &PerpMeta) -> Leverage {
    black_box(asset);
    black_box(state.default)
}

#[inline(never)]
fn resize(
    asset: usize,
    old: i64,
    new: i64,
    count: &mut u64,
    other: Option<&mut L1Map<usize, i64>>,
    ctx: &mut Context,
) {
    black_box((other, ctx));
    if old == 0 && new != 0 {
        *count = count.saturating_add(1);
    }
    if new == 0 && old != 0 {
        *count = count.saturating_sub(1);
    }
    black_box(asset);
}

#[inline(never)]
fn update_leverage(sink: &mut Sink, key: [u8; 20], asset: usize, current: u32) {
    sink.last = Some((key, asset, current));
}

#[inline(always)]
fn initial(asset: usize, state: &PerpMeta) -> Position {
    // Initialize before resolving the table, then reset the quantity fields.
    // This order keeps the default leverage in the insertion buffer.
    let mut row = Position {
        leverage: default_leverage(asset, state),
        size: 0,
        table: 0,
        opaque: 0,
        funding: [0; 2],
        extra: 0,
    };
    let info = if asset / 10000 == state.pdi {
        state.universe.get(asset % 10000)
    } else {
        None
    };
    let table = info.unwrap().table;
    row.size = 0;
    row.table = table;
    row.opaque = 0;
    row.funding = [0; 2];
    row.extra = 0;
    row
}

/// Node #115, 0x4204890. Set the table ID, retaining the leverage and size.
pub fn set_margin_table(
    book: &mut Book,
    asset: usize,
    state: &PerpMeta,
    other: Option<&mut L1Map<usize, i64>>,
    ctx: &mut Context,
    table: &u32,
) {
    let entry = book.positions.entry(asset);
    let (row, old_size, old_divisor) = match entry {
        Entry::Occupied(_) => {
            let row = match entry {
                Entry::Occupied(map::OccupiedEntry::Small { map, idx }) => map::small_mut(map, idx),
                Entry::Occupied(map::OccupiedEntry::Large(e)) => e.into_mut(),
                Entry::Vacant(_) => unreachable!(),
            };
            let size = row.size;
            let divisor = row.divisor();
            (row, size, divisor)
        }
        Entry::Vacant(_) => (entry.or_insert_with(|| initial(asset, state)), 0, 0),
    };
    row.table = *table;
    let size = row.size;
    let current = row.divisor();
    resize(asset, old_size, size, &mut book.count, other, ctx);
    if let Some(sink) = &mut ctx.notify {
        let key = ctx.key;
        if old_divisor == 0 || old_divisor != current {
            update_leverage(sink, key, asset, current)
        }
    }
}

// Additional consumers keep entry and insert helpers out of line.
pub fn position_slot(book: &mut Book, asset: usize) -> Entry<'_, usize, Position> {
    book.positions.entry(asset)
}

pub fn ensure_position(book: &mut Book, asset: usize, row: Position) -> &mut Position {
    book.positions.entry(asset).or_insert(row)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    fn fixture(tree: bool) -> (Book, PerpMeta) {
        let positions = if tree {
            L1Map::Large(Default::default())
        } else {
            L1Map::default()
        };
        let state = PerpMeta {
            universe: vec![Info {
                pad: [0; 3],
                table: 37,
            }],
            gap: [0; 7],
            pdi: 1,
            default: Leverage::Isolated {
                leverage: 7,
                raw_usd: 13,
            },
        };
        (
            Book {
                positions,
                count: 0,
            },
            state,
        )
    }

    fn row(book: &mut Book) -> &mut Position {
        match position_slot(book, 10000) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(_) => panic!("expected inserted position"),
        }
    }

    #[test]
    fn measured_offsets() {
        assert_eq!(size_of::<Position>(), 64);
        assert_eq!(size_of::<(usize, Position)>(), 72);
        assert_eq!(offset_of!(Position, size), 16);
        assert_eq!(offset_of!(Position, funding), 32);
        assert_eq!(offset_of!(Position, table), 56);
        assert_eq!(offset_of!(Book, count), 32);
        assert_eq!(offset_of!(Context, notify), 24);
        assert_eq!(offset_of!(PerpMeta, pdi), 80);
        assert_eq!(size_of::<Info>(), 32);
        assert_eq!(offset_of!(Info, table), 24);
    }

    #[test]
    fn new_table_overrides_metadata_for_both_representations() {
        for tree in [false, true] {
            let (mut book, state) = fixture(tree);
            let mut sink = Sink::default();
            let mut ctx = Context {
                key: [42; 20],
                notify: Some(&mut sink),
            };
            set_margin_table(&mut book, 10000, &state, None, &mut ctx, &u32::MAX);
            assert_eq!(sink.last, Some(([42; 20], 10000, 7)));
            assert_eq!(book.count, 0);
            let p = row(&mut book);
            assert_eq!((p.table, p.size, p.funding), (u32::MAX, 0, [0, 0]));
            assert!(matches!(
                p.leverage,
                Leverage::Isolated {
                    leverage: 7,
                    raw_usd: 13
                }
            ));
        }
    }

    #[test]
    fn hit_preserves_state_and_skips_metadata_and_notification() {
        for tree in [false, true] {
            let (mut book, mut state) = fixture(tree);
            let mut ctx = Context {
                key: [0; 20],
                notify: None,
            };
            set_margin_table(&mut book, 10000, &state, None, &mut ctx, &41);
            let p = row(&mut book);
            p.size = -5;
            p.funding = [11, 22];
            p.extra = 99;
            p.opaque = 123;
            p.leverage = Leverage::Cross(3);
            book.count = 1;
            state.universe.clear();
            let mut sink = Sink::default();
            let mut ctx = Context {
                key: [4; 20],
                notify: Some(&mut sink),
            };
            set_margin_table(&mut book, 10000, &state, None, &mut ctx, &0);
            assert_eq!(sink.last, None);
            assert_eq!(book.count, 1);
            let p = row(&mut book);
            assert_eq!(
                (p.table, p.size, p.funding, p.opaque, p.extra),
                (0, -5, [11, 22], 123, 99)
            );
            assert!(matches!(p.leverage, Leverage::Cross(3)));
        }
    }

    #[test]
    fn zero_divisor_notifies_even_when_unchanged() {
        let (mut book, mut state) = fixture(false);
        state.default = Leverage::Cross(0);
        let mut sink = Sink::default();
        for id in [1, 1, 2] {
            let mut ctx = Context {
                key: [1; 20],
                notify: Some(&mut sink),
            };
            set_margin_table(&mut book, 10000, &state, None, &mut ctx, &id);
            assert_eq!(sink.last.take(), Some(([1; 20], 10000, 0)));
            assert_eq!(row(&mut book).table, id);
        }
    }

    #[test]
    fn invalid_partition_or_index_panics_before_insert() {
        for asset in [0, 10001] {
            let (mut book, state) = fixture(false);
            let mut ctx = Context {
                key: [0; 20],
                notify: None,
            };
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                set_margin_table(&mut book, asset, &state, None, &mut ctx, &1);
            }));
            assert!(result.is_err());
            assert!(matches!(position_slot(&mut book, asset), Entry::Vacant(_)));
        }
    }
}
