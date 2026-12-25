// Snapshot the preexisting row before applying the netting transition. A
// first insertion has no previous divisor, even though the new row does.
pub fn store(
    book: &mut Book,
    asset: usize,
    state: &PerpMeta,
    other: Option<&mut L1Map<usize, SignedSz>>,
    ctx: &mut Context,
    cash: &mut i64,
    args: &Args,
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

    // Failed validation leaves an inserted default visible. Both the position
    // and cash must be committed before updating the count and notifications.
    #[inline(always)]
    fn apply(row: &mut Position, cash: &mut i64, args: &Args) {
        let (new, balance) = transition(
            *row,
            *args.price,
            *args.delta,
            *cash,
            *args.floor,
            *args.cap,
        )
        .unwrap();
        *row = new;
        *cash = balance;
    }
    apply(row, cash, args);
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
