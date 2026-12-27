#![forbid(unsafe_code)]
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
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
pub static ALERTS: AtomicUsize = AtomicUsize::new(0);
#[inline(never)]
pub fn quantity_alert(code: u8, location: &'static std::panic::Location) {
    ALERTS.fetch_add(1, Ordering::Relaxed);
    black_box((code, location));
}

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

/// Node #115, 0x42044d0. Update size and report the old and new state.
pub fn adjust_size(
    book: &mut Book,
    asset: usize,
    state: &PerpMeta,
    other: Option<&mut L1Map<usize, i64>>,
    ctx: &mut Context,
    delta: &i64,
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
    let delta = *delta;
    let old = row.size;
    let new = old.checked_add(delta).unwrap_or_else(|| {
        quantity_alert(0, std::panic::Location::caller());
        old.saturating_add(delta)
    });
    if old != new {
        row.funding[1] = 0;
        // Separate same-sign and crossing writes preserve the observed
        // reload of the totals argument on both paths.
        if old.signum() != new.signum() {
            row.funding[0] = 0;
            row.size = new;
        } else {
            row.size = new;
        }
    }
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
    fn insertion_and_leverage_notifications() {
        for tree in [false, true] {
            let (mut book, state) = fixture(tree);
            let mut sink = Sink::default();
            for (pass, expected) in [(0, Some(7)), (1, None), (2, Some(0))] {
                if pass == 2 {
                    row(&mut book).leverage = Leverage::Cross(0);
                }
                let mut ctx = Context {
                    key: [42; 20],
                    notify: Some(&mut sink),
                };
                adjust_size(&mut book, 10000, &state, None, &mut ctx, &2);
                assert_eq!(sink.last.take(), expected.map(|d| ([42; 20], 10000, d)));
                assert_eq!(book.count, 1);
                let p = row(&mut book);
                assert_eq!((p.size, p.table), ((pass + 1) * 2, 37));
                if pass == 0 {
                    assert!(matches!(
                        p.leverage,
                        Leverage::Isolated {
                            leverage: 7,
                            raw_usd: 13
                        }
                    ));
                }
            }
        }
    }

    #[test]
    fn no_change_same_sign_crossing_and_zero() {
        for tree in [false, true] {
            let (mut book, state) = fixture(tree);
            let mut ctx = Context {
                key: [0; 20],
                notify: None,
            };
            for (delta, size, funding) in [
                (3, 3, [0, 0]),
                (0, 3, [8, 9]),
                (2, 5, [8, 0]),
                (-7, -2, [0, 0]),
                (-1, -3, [8, 0]),
                (3, 0, [0, 0]),
                (-1, -1, [0, 0]),
            ] {
                adjust_size(&mut book, 10000, &state, None, &mut ctx, &delta);
                let p = row(&mut book);
                assert_eq!((p.size, p.funding), (size, funding));
                p.funding = [8, 9];
            }
        }
    }

    #[test]
    fn saturating_add_reports_even_when_already_at_limit() {
        let (mut book, state) = fixture(false);
        let mut ctx = Context {
            key: [1; 20],
            notify: None,
        };
        adjust_size(&mut book, 10000, &state, None, &mut ctx, &0);
        let before = ALERTS.load(Ordering::Relaxed);
        for (old, delta, limit) in [
            (i64::MAX - 1, 2, i64::MAX),
            (i64::MIN + 1, -2, i64::MIN),
            (i64::MAX, 1, i64::MAX),
            (i64::MIN, -1, i64::MIN),
        ] {
            row(&mut book).size = old;
            row(&mut book).funding = [8, 9];
            adjust_size(&mut book, 10000, &state, None, &mut ctx, &delta);
            let p = row(&mut book);
            assert_eq!(
                (p.size, p.funding),
                (limit, [8, if old == limit { 9 } else { 0 }])
            );
        }
        assert_eq!(ALERTS.load(Ordering::Relaxed) - before, 4);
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
                adjust_size(&mut book, asset, &state, None, &mut ctx, &1);
            }));
            assert!(result.is_err());
            assert!(matches!(position_slot(&mut book, asset), Entry::Vacant(_)));
        }
    }
}
