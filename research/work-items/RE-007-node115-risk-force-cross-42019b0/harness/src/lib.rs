#![forbid(unsafe_code)]
use std::hint::black_box;
use std::num::NonZeroU32;
use std::sync::LazyLock;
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

pub struct ForceCrossArgs<'a> {
    pub leverage: &'a u32,
}

// Harness boundaries supply a default, a lazy initialization hook, count zero
// crossings, and record overflow alerts and leverage notifications.
static BUILD_MODE_TEXT: LazyLock<String> = LazyLock::new(|| black_box(String::new()));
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

#[inline(always)]
fn apply_force_cross(row: &mut Position, cash: &mut i64, args: &ForceCrossArgs<'_>) {
    let new_lev = *args.leverage;
    if row.table == 50 && matches!(row.leverage, Leverage::Cross(_)) && row.divisor() == new_lev {
        return;
    }
    if let Leverage::Isolated { leverage, raw_usd } = row.leverage {
        if leverage > new_lev {
            return;
        }
        let old = *cash;
        let new = old.checked_add(raw_usd).unwrap_or_else(|| {
            quantity_alert(0, std::panic::Location::caller());
            old.saturating_add(raw_usd)
        });
        *cash = new;
    }
    let _ = LazyLock::force(&BUILD_MODE_TEXT);
    row.table = 50;
    row.leverage = Leverage::Cross(new_lev);
}

/// Node #115, 0x42019b0. Force a position to cross leverage with table 50 when eligible.
pub fn force_cross_leverage(
    book: &mut Book,
    asset: usize,
    state: &PerpMeta,
    other: Option<&mut L1Map<usize, i64>>,
    ctx: &mut Context,
    cash: &mut i64,
    args: &ForceCrossArgs<'_>,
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
            let divisor = NonZeroU32::new(row.divisor());
            (row, size, divisor)
        }
        Entry::Vacant(_) => (entry.or_insert_with(|| initial(asset, state)), 0, None),
    };
    apply_force_cross(row, cash, args);
    let size = row.size;
    let current = row.divisor();
    resize(asset, old_size, size, &mut book.count, other, ctx);
    if let Some(sink) = &mut ctx.notify {
        let key = ctx.key;
        if old_divisor.map_or(true, |d| d.get() != current) {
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
    fn isolated_converts_when_leverage_leq_target_and_returns_margin() {
        for tree in [false, true] {
            let (mut book, state) = fixture(
                tree,
                Leverage::Isolated {
                    leverage: 5,
                    raw_usd: 250,
                },
            );
            let mut sink = Sink::default();
            let mut ctx = Context {
                key: [7; 20],
                notify: Some(&mut sink),
            };
            let mut cash = 1000;
            let args = ForceCrossArgs { leverage: &10 };
            force_cross_leverage(&mut book, 10000, &state, None, &mut ctx, &mut cash, &args);
            assert_eq!(cash, 1250);
            assert_eq!(sink.last, Some(([7; 20], 10000, 10)));
            let p = row(&mut book);
            assert_eq!(p.table, 50);
            assert!(matches!(p.leverage, Leverage::Cross(10)));
        }
    }

    #[test]
    fn isolated_skips_when_leverage_exceeds_target() {
        for tree in [false, true] {
            let (mut book, state) = fixture(
                tree,
                Leverage::Isolated {
                    leverage: 20,
                    raw_usd: 500,
                },
            );
            let mut ctx = Context {
                key: [3; 20],
                notify: None,
            };
            let mut cash = 100;
            let args = ForceCrossArgs { leverage: &10 };
            force_cross_leverage(&mut book, 10000, &state, None, &mut ctx, &mut cash, &args);
            assert_eq!(cash, 100);
            let p = row(&mut book);
            assert_eq!(p.table, 37);
            assert!(matches!(
                p.leverage,
                Leverage::Isolated {
                    leverage: 20,
                    raw_usd: 500
                }
            ));
        }
    }

    #[test]
    fn already_cross_table50_same_leverage_is_noop_and_skips_notify() {
        let (mut book, state) = fixture(false, Leverage::Cross(10));
        let mut ctx = Context {
            key: [9; 20],
            notify: None,
        };
        let mut cash = 50;
        let args = ForceCrossArgs { leverage: &10 };
        force_cross_leverage(&mut book, 10000, &state, None, &mut ctx, &mut cash, &args);
        assert_eq!(row(&mut book).table, 50);

        let mut sink = Sink::default();
        let mut ctx = Context {
            key: [9; 20],
            notify: Some(&mut sink),
        };
        force_cross_leverage(&mut book, 10000, &state, None, &mut ctx, &mut cash, &args);
        assert_eq!(sink.last, None);
        assert_eq!(cash, 50);
    }

    #[test]
    fn isolated_cash_add_overflow_alerts_and_saturates() {
        let (mut book, state) = fixture(
            false,
            Leverage::Isolated {
                leverage: 5,
                raw_usd: 10,
            },
        );
        let before = ALERTS.load(Ordering::Relaxed);
        let mut ctx = Context {
            key: [1; 20],
            notify: None,
        };
        let mut cash = i64::MAX - 3;
        let args = ForceCrossArgs { leverage: &5 };
        force_cross_leverage(&mut book, 10000, &state, None, &mut ctx, &mut cash, &args);
        assert_eq!(cash, i64::MAX);
        assert_eq!(ALERTS.load(Ordering::Relaxed), before + 1);
        assert_eq!(row(&mut book).table, 50);
        assert!(matches!(row(&mut book).leverage, Leverage::Cross(5)));
    }

    #[test]
    fn invalid_partition_or_index_panics_before_insert() {
        for asset in [0, 10001] {
            let (mut book, state) = fixture(false, Leverage::Cross(5));
            let mut ctx = Context {
                key: [0; 20],
                notify: None,
            };
            let mut cash = 0;
            let args = ForceCrossArgs { leverage: &10 };
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                force_cross_leverage(&mut book, asset, &state, None, &mut ctx, &mut cash, &args);
            }));
            assert!(result.is_err());
            assert!(matches!(position_slot(&mut book, asset), Entry::Vacant(_)));
        }
    }
}
