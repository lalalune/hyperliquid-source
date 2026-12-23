// RE-007 (risk): node #115 position debit at 0x42020f0, MIT.
// Appended with close.rs to the generated netting writeback crate of RE-007-risk-netting-115.
// Debit an amount from raw_usd of an isolated position, else from the cross cash balance;
// overflow raises the quantity alert (GOT call into the sink crate) and saturates.
pub fn debit(
    book: &mut Book,
    asset: usize,
    state: &PerpMeta,
    other: Option<&mut L1Map<usize, SignedSz>>,
    ctx: &mut Context,
    cash: &mut i64,
    amount: &i64,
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
    let slot = match &mut row.leverage {
        Leverage::Isolated { raw_usd, .. } => raw_usd,
        Leverage::Cross(_) => cash,
    };
    let amount = *amount;
    let v = *slot;
    *slot = match v.checked_sub(amount) {
        Some(x) => x,
        None => {
            leverage_update_sink::quantity_alert(0, std::panic::Location::caller());
            v.saturating_sub(amount)
        }
    };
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
