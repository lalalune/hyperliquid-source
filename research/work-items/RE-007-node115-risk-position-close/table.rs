// RE-007 (risk): node #115 position set_table at 0x4202c80, MIT.
// Appended to the generated netting writeback crate of RE-007-risk-netting-115.
// Clamp the leverage divisor to *max, ask a per-table cache (L1Map<u32, u8>, entry 0x3cc7880)
// whether the row table may move, and if so store *new_table; then the size count and notify.
// compare_tables and cached are stand-ins: cached is the out-of-line Entry::or_insert_with
// instance at 0x3f17df0 and compare_tables is the closure body it runs (not rebuilt here).
// The cache value type is inferred from the `== 1` test only (u8 or a two-variant enum).
#[repr(C)]
pub struct TableArgs<'a> {
    max: &'a u8,
    cache: &'a mut L1Map<u32, u8>,
    a: &'a u64,
    b: &'a u64,
    new_table: &'a u32,
}
#[inline(never)]
pub fn compare_tables(a: &u64, table: &u32, b: &u64) -> u8 {
    (std::hint::black_box((a, table, b)).1 == &0) as u8
}
#[inline(never)]
fn cached<'b, F: FnOnce() -> u8>(e: Entry<'b, u32, u8>, f: F) -> &'b mut u8 {
    e.or_insert_with(f)
}
pub fn set_table(
    book: &mut Book,
    asset: usize,
    state: &PerpMeta,
    other: Option<&mut L1Map<usize, SignedSz>>,
    ctx: &mut Context,
    args: &mut TableArgs,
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
    let max = *args.max as u32;
    match &mut row.leverage {
        Leverage::Cross(d) | Leverage::Isolated { leverage: d, .. } => *d = (*d).min(max),
    }
    let TableArgs { cache, a, b, .. } = args;
    let changed = *cached(cache.entry(row.table), || compare_tables(a, &row.table, b)) == 1;
    if changed {
        row.table = *args.new_table;
    }
    let size = row.size;
    let current = row.divisor();
    resize(asset, old_size, size, &mut book.count, other, ctx);
    if let Some(sink) = &mut ctx.notify {
        let key = notify::Address(ctx.key);
        if old_divisor == 0 || old_divisor != current {
            notify::update_leverage(sink, key, asset as u64, current)
        }
    }
}
