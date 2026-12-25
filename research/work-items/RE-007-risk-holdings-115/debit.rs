pub fn store(
    book: &mut Book,
    asset: usize,
    state: &PerpMeta,
    other: Option<&mut L1Map<usize, SignedSz>>,
    ctx: &mut Context,
    amount: &i64,
) {
    let entry = book.positions.entry(asset);
    let (row, old_size, old_divisor) = match entry {
        Entry::Occupied(_) => {
            // Read the two in-place representations without moving the entire entry.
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

    // This adjustment is only valid for an isolated row. The check comes
    // after insertion, including on the default cross-margin path.
    if row.leverage.mode != 1 {
        unreachable!()
    }
    let charge = *amount;
    let balance = row.leverage.raw_usd;
    row.leverage.raw_usd = balance.checked_sub(charge).unwrap_or_else(|| {
        use node115_overflow_event::overflow_event::{Kind, overflow_event};
        overflow_event(Kind::K0);
        balance.saturating_sub(charge)
    });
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
