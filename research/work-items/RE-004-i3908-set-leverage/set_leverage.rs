// RE-004 (#3908): node #115 position set_leverage at 0x4203000, MIT.
// Appended to the generated netting writeback crate of RE-007-risk-netting-115
// (types Book, Position, Leverage, Context, PerpMeta, resize and initial come from there).
// Stores the margin table and the leverage of a position, which is made if it does not exist.
// An isolated position that stays isolated keeps its raw_usd. Then the size count and the notification.
#[repr(C)]
pub struct LeverageArgs<'a> {
    table: &'a u32,
    cross: &'a bool,
    leverage: &'a u32,
}
pub fn set_leverage(
    book: &mut Book,
    asset: usize,
    state: &PerpMeta,
    other: Option<&mut L1Map<usize, SignedSz>>,
    ctx: &mut Context,
    args: &LeverageArgs,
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
    row.table = *args.table;
    let (cross, leverage) = (*args.cross, *args.leverage);
    let old = row.leverage;
    if matches!(old, Leverage::Isolated { .. }) {
        if cross {
            row.leverage = Leverage::Cross(leverage);
        } else {
            let raw_usd = if let Leverage::Isolated { raw_usd, .. } = old { raw_usd } else { 0 };
            row.leverage = Leverage::Isolated { leverage, raw_usd };
        }
    } else if cross {
        row.leverage = Leverage::Cross(leverage);
    } else {
        row.leverage = Leverage::Isolated { leverage, raw_usd: 0 };
    }
    let size = row.size;
    let current = row.divisor();
    resize(asset, old_size, size, &mut book.count, other, ctx);
    if let Some(sink) = &mut ctx.notify {
        let key = notify::Address(ctx.key);
        if old_divisor != current {
            notify::update_leverage(sink, key, asset as u64, current)
        }
    }
}
