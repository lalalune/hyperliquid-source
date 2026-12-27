#![forbid(unsafe_code)]
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
pub mod map;
use map::{Entry, L1Map};
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Leverage {
    mode: u32,
    leverage: u32,
    raw_usd: i64,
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
        self.leverage.leverage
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

#[inline(always)]
fn report() {
    quantity_alert(0, std::panic::Location::caller());
}

/// Node #115, 0x4203d00. Debit the isolated balance or cross cash.
pub fn debit(
    book: &mut Book,
    asset: usize,
    state: &PerpMeta,
    other: Option<&mut L1Map<usize, i64>>,
    ctx: &mut Context,
    cash: &mut i64,
    amount: &i64,
) {
    let entry = book.positions.entry(asset);
    let (row, old_size, old_divisor, amount) = match entry {
        Entry::Occupied(_) => {
            let row = match entry {
                Entry::Occupied(map::OccupiedEntry::Small { map, idx }) => map::small_mut(map, idx),
                Entry::Occupied(map::OccupiedEntry::Large(e)) => e.into_mut(),
                Entry::Vacant(_) => unreachable!(),
            };
            let size = row.size;
            let divisor = row.divisor();
            (row, size, divisor, *amount)
        }
        Entry::Vacant(_) => (
            entry.or_insert_with(|| initial(asset, state)),
            0,
            0,
            *amount,
        ),
    };

    #[inline(always)]
    fn apply(row: &mut Position, cash: &mut i64, amount: i64) {
        match row.leverage.mode {
            1 => {
                let old = row.leverage.raw_usd;
                row.leverage.raw_usd = old.checked_sub(amount).unwrap_or_else(|| {
                    report();
                    old.saturating_sub(amount)
                });
            }
            _ => {
                let old = *cash;
                *cash = old.checked_sub(amount).unwrap_or_else(|| {
                    report();
                    old.saturating_sub(amount)
                });
            }
        }
    }
    apply(row, cash, amount);
    let size = row.size;
    let current = row.divisor();
    resize(asset, old_size, size, &mut book.count, other, ctx);
    if let Some(sink) = &mut ctx.notify {
        let key = ctx.key;
        // The cold return reproduces the cross-arm register saves. It is
        // a code generation hint, not an estimate of trading frequency.
        if old_divisor != 0 && old_divisor == current {
            std::hint::cold_path();
            return;
        }
        update_leverage(sink, key, asset, current)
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
            default: Leverage {
                mode: 1,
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
        assert_eq!(offset_of!(Leverage, mode), 0);
        assert_eq!(offset_of!(Leverage, leverage), 4);
        assert_eq!(offset_of!(Leverage, raw_usd), 8);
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
    fn isolated_debits_and_notifications() {
        for tree in [false, true] {
            let (mut book, mut state) = fixture(tree);
            let mut cash = 53;
            let mut sink = Sink::default();
            for (amount, expected, notify) in [(5, 8, Some(7)), (-3, 11, None), (0, 11, Some(0))] {
                if amount == 0 {
                    row(&mut book).leverage.leverage = 0;
                }
                let mut ctx = Context {
                    key: [42; 20],
                    notify: Some(&mut sink),
                };
                debit(&mut book, 10000, &state, None, &mut ctx, &mut cash, &amount);
                assert_eq!(sink.last.take(), notify.map(|d| ([42; 20], 10000, d)));
                let p = row(&mut book);
                assert_eq!((p.size, p.table, p.leverage.raw_usd), (0, 37, expected));
                assert_eq!((cash, book.count), (53, 0));
                // Occupied entries bypass the now-invalid metadata.
                state.universe.clear();
            }
        }
    }

    #[test]
    fn cross_debits_only_cash() {
        for tree in [false, true] {
            let (mut book, mut state) = fixture(tree);
            state.default.mode = 0;
            let mut cash = 5;
            let mut ctx = Context {
                key: [0; 20],
                notify: None,
            };
            debit(&mut book, 10000, &state, None, &mut ctx, &mut cash, &9);
            assert_eq!(cash, -4);
            let p = row(&mut book);
            p.size = -8;
            p.funding = [19, 20];
            book.count = 1;
            let mut totals = L1Map::default();
            debit(
                &mut book,
                10000,
                &state,
                Some(&mut totals),
                &mut ctx,
                &mut cash,
                &-5,
            );
            let p = row(&mut book);
            assert_eq!((p.leverage.raw_usd, p.size, p.funding), (13, -8, [19, 20]));
            assert_eq!((cash, book.count), (1, 1));
        }
    }

    #[test]
    fn overflow_alerts_and_saturates_only_the_selected_balance() {
        let mut ctx = Context {
            key: [0; 20],
            notify: None,
        };
        for mode in [0, 1] {
            for (old, amount, expected, alerts) in [
                (i64::MAX, -1, i64::MAX, 1),
                (i64::MIN, 1, i64::MIN, 1),
                (0, i64::MIN, i64::MAX, 1),
                (-2, i64::MAX, i64::MIN, 1),
                (-1, i64::MIN, i64::MAX, 0),
                (-1, i64::MAX, i64::MIN, 0),
            ] {
                let (mut book, mut state) = fixture(false);
                state.default.mode = mode;
                state.default.raw_usd = old;
                let mut cash = old;
                let before = ALERTS.load(Ordering::Relaxed);
                debit(&mut book, 10000, &state, None, &mut ctx, &mut cash, &amount);
                let raw = row(&mut book).leverage.raw_usd;
                assert_eq!(
                    (cash, raw),
                    if mode == 1 {
                        (old, expected)
                    } else {
                        (expected, old)
                    }
                );
                assert_eq!(ALERTS.load(Ordering::Relaxed) - before, alerts);
            }
        }
    }

    #[test]
    fn invalid_metadata_fails_before_insertion_or_debit() {
        for asset in [0, 10001, usize::MAX] {
            let (mut book, state) = fixture(false);
            let mut ctx = Context {
                key: [0; 20],
                notify: None,
            };
            let mut cash = 7;
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                debit(&mut book, asset, &state, None, &mut ctx, &mut cash, &1);
            }));
            assert!(result.is_err());
            assert!(matches!(position_slot(&mut book, asset), Entry::Vacant(_)));
            assert_eq!(cash, 7);
        }
    }
}
