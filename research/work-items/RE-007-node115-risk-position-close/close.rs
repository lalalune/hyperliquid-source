// RE-007 (risk): node #115 position close at 0x4201dd0, MIT.
// Appended to the generated netting writeback crate of RE-007-risk-netting-115
// (types Book, Position, Leverage, Context, PerpMeta, resize and initial come from there).
// Zero an isolated position: size and funding when the size is non-zero, then raw_usd;
// a cross position is unreachable here. Then the size count and leverage notifications.
pub fn close(
    book: &mut Book,
    asset: usize,
    state: &PerpMeta,
    other: Option<&mut L1Map<usize, SignedSz>>,
    ctx: &mut Context,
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
    if row.size != 0 {
        row.size = 0;
        row.funding = [0; 2];
    }
    if let Leverage::Cross(_) = row.leverage { unreachable!() }
    if let Leverage::Isolated { raw_usd, .. } = &mut row.leverage { *raw_usd = 0 }
    let current = row.divisor();
    resize(asset, old_size, 0, &mut book.count, other, ctx);
    if let Some(sink) = &mut ctx.notify {
        let key = notify::Address(ctx.key);
        if old_divisor == 0 || old_divisor != current {
            notify::update_leverage(sink, key, asset as u64, current)
        }
    }
}
