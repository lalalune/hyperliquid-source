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
    let (row, size, divisor) = match entry {
        Entry::Occupied(e) => {
            let p = e.into_mut();
            let s = p.size;
            let d = Some(p.divisor());
            (p, s, d)
        }
        Entry::Vacant(_) => {
            let value = initial(asset, state);
            let Entry::Vacant(e) = entry else {
                unreachable!()
            };
            (e.insert(value), 0, None)
        }
    };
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
    let current = row.divisor();
    resize(asset, size, row.size, &mut book.count, other, ctx);
    if let Some(sink) = &mut ctx.notify {
        let key = notify::Address(ctx.key);
        if divisor.is_none_or(|d| d != current) {
            notify::update_leverage(sink, &key, asset as u64, current)
        }
    }
}

// A second caller of the same deque specialization, used only in this build.
pub fn insert_row(
    rows: &mut std::collections::VecDeque<(usize, Position)>,
    index: usize,
    asset: usize,
    row: Position,
) {
    rows.insert(index, (asset, row));
}
