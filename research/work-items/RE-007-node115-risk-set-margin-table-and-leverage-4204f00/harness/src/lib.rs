#![forbid(unsafe_code)]
use std::hint::black_box;

pub mod map;
use map::{Entry, L1Map};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

#[repr(C)]
pub struct Book {
    positions: L1Map<usize, Position>,
    count: u64,
}

#[inline(never)]
fn default_leverage(asset: usize, state: &PerpMeta) -> Leverage {
    black_box(asset);
    black_box(state.default)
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

fn update_nonzero_count(
    asset: usize,
    old_size: i64,
    new_size: i64,
    book: &mut Book,
    other: Option<&mut L1Map<usize, i64>>,
) {
    let was_nonzero = old_size != 0;
    let is_nonzero = new_size != 0;
    if (!was_nonzero) & is_nonzero {
        book.count = book.count.saturating_add(1);
    } else if was_nonzero & (!is_nonzero) {
        if book.count != 0 {
            book.count -= 1;
        }
    }
    if let Some(other) = other {
        let e = other.entry(asset);
        black_box(e);
    }
}

#[inline(always)]
fn modify_position<F: FnOnce(&mut Position)>(
    book: &mut Book,
    asset: usize,
    state: &PerpMeta,
    f: F,
) {
    let entry = book.positions.entry(asset);
    let (row, old_size) = match entry {
        Entry::Occupied(_) => {
            let row = match entry {
                Entry::Occupied(map::OccupiedEntry::Small { map, idx }) => {
                    map::small_mut(map, idx)
                }
                Entry::Occupied(map::OccupiedEntry::Large(e)) => e.into_mut(),
                Entry::Vacant(_) => unreachable!(),
            };
            let size = row.size;
            (row, size)
        }
        Entry::Vacant(_) => (entry.or_insert_with(|| initial(asset, state)), 0),
    };
    f(row);
    let new_size = row.size;
    update_nonzero_count(asset, old_size, new_size, book, None);
}

/// Node #115, 0x4204f00. Set the margin table ID and update leverage while
/// preserving cross vs isolated mode, isolated raw_usd, and position size.
pub fn set_margin_table_and_leverage(
    book: &mut Book,
    asset: usize,
    state: &PerpMeta,
    table: &u32,
    leverage: &u32,
) {
    let table = *table;
    let leverage = *leverage;
    modify_position(book, asset, state, |row| {
        row.table = table;
        row.leverage = match row.leverage {
            Leverage::Cross(_) => Leverage::Cross(leverage),
            Leverage::Isolated { raw_usd, .. } => Leverage::Isolated { leverage, raw_usd },
        };
    });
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

    fn fixture(tree: bool, default: Leverage) -> (Book, PerpMeta) {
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
            default,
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
        match book.positions.entry(10000) {
            Entry::Occupied(map::OccupiedEntry::Small { map, idx }) => map::small_mut(map, idx),
            Entry::Occupied(map::OccupiedEntry::Large(e)) => e.into_mut(),
            Entry::Vacant(_) => panic!("missing position"),
        }
    }

    #[test]
    fn measured_offsets() {
        assert_eq!(size_of::<Info>(), 32);
        assert_eq!(offset_of!(Info, table), 24);
        assert_eq!(offset_of!(PerpMeta, universe), 0);
        assert_eq!(offset_of!(PerpMeta, pdi), 80);
        assert_eq!(size_of::<Position>(), 64);
        assert_eq!(offset_of!(Position, leverage), 0);
        assert_eq!(offset_of!(Position, size), 16);
        assert_eq!(offset_of!(Position, table), 56);
        assert_eq!(offset_of!(Book, count), 32);
    }

    #[test]
    fn miss_inserts_and_overrides_table_and_leverage_for_both_modes_and_maps() {
        for tree in [false, true] {
            for (default, want) in [
                (Leverage::Cross(5), Leverage::Cross(12)),
                (
                    Leverage::Isolated {
                        leverage: 7,
                        raw_usd: -12345,
                    },
                    Leverage::Isolated {
                        leverage: 12,
                        raw_usd: -12345,
                    },
                ),
            ] {
                let (mut book, state) = fixture(tree, default);
                set_margin_table_and_leverage(&mut book, 10000, &state, &99, &12);
                assert_eq!(book.count, 0);
                let p = row(&mut book);
                assert_eq!((p.table, p.size, p.opaque, p.funding, p.extra), (99, 0, 0, [0, 0], 0));
                assert_eq!(p.leverage, want);
            }
        }
    }

    #[test]
    fn hit_updates_table_and_leverage_while_preserving_state_and_skipping_metadata() {
        for tree in [false, true] {
            let (mut book, mut state) = fixture(tree, Leverage::Cross(3));
            set_margin_table_and_leverage(&mut book, 10000, &state, &41, &10);
            let p = row(&mut book);
            p.size = -5;
            p.funding = [11, 22];
            p.extra = 99;
            p.opaque = 123;
            p.leverage = Leverage::Isolated {
                leverage: 10,
                raw_usd: 777,
            };
            book.count = 1;
            state.universe.clear();

            set_margin_table_and_leverage(&mut book, 10000, &state, &88, &25);
            assert_eq!(book.count, 1);
            let p = row(&mut book);
            assert_eq!(
                (p.table, p.size, p.funding, p.opaque, p.extra),
                (88, -5, [11, 22], 123, 99)
            );
            assert_eq!(
                p.leverage,
                Leverage::Isolated {
                    leverage: 25,
                    raw_usd: 777
                }
            );
        }
    }

    #[test]
    fn nonzero_count_transitions_and_bounds() {
        let (mut book, _) = fixture(false, Leverage::Cross(1));
        update_nonzero_count(10000, 0, 10, &mut book, None);
        assert_eq!(book.count, 1);
        update_nonzero_count(10000, 10, 20, &mut book, None);
        assert_eq!(book.count, 1);
        update_nonzero_count(10000, 20, 0, &mut book, None);
        assert_eq!(book.count, 0);
        update_nonzero_count(10000, 20, 0, &mut book, None);
        assert_eq!(book.count, 0);
        book.count = u64::MAX;
        update_nonzero_count(10000, 0, 1, &mut book, None);
        assert_eq!(book.count, u64::MAX);
    }

    #[test]
    fn invalid_partition_or_index_panics_before_insert() {
        for asset in [0, 10001] {
            let (mut book, state) = fixture(false, Leverage::Cross(5));
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                set_margin_table_and_leverage(&mut book, asset, &state, &1, &2);
            }));
            assert!(result.is_err());
            assert!(matches!(position_slot(&mut book, asset), Entry::Vacant(_)));
        }
    }
}
