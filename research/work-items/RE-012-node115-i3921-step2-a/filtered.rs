// SPDX-License-Identifier: MIT
// Inside the position-filter-closure harness row module. The arithmetic is
// adapted from its position_row. The caller has already ruled out flat rows.
fn filtered_row<const N: usize>(
    p: &Position,
    size: std::num::NonZeroI64,
    asset: usize,
    user: &Address,
    source: &mut Source<'_>,
) -> Row {
    // Keep the liquidation argument distinct from the cache capture.
    let owner = *user;
    let szi = size.get();
    let Position {
        leverage,
        funding,
        entry,
        ..
    } = *p;
    let (dex, account) = source.resolve(*user, asset / 10_000, leverage.kind == Kind::Cross);
    let mark = dex.mark(asset);
    let ntl = i64::try_from(mark)
        .ok()
        .and_then(|m| m.checked_mul(szi))
        .unwrap();
    let pnl = if myerr::pxm::is_zero(entry) {
        0
    } else {
        let e = i64::try_from(entry).unwrap();
        sub(ntl, if szi > 0 { e } else { -e })
    };
    let entry_px = myerr::pxm::entry_px(entry, szi, dex, asset);
    let value = leverage.value;
    let abs_ntl = ntl.unsigned_abs();
    let initial = abs_ntl / u64::from(value.get());
    let margin = if leverage.kind == Kind::Isolated {
        add(ntl, leverage.raw_usd).max(0) as u64
    } else {
        initial
    };
    let liquidation_px = account.and_then(|a| liquidation(p, asset, owner, dex, a, ntl));
    let roe = if entry == 0 {
        0.0
    } else {
        pnl.saturating_mul(i64::from(value.get())) as f64 / entry as f64
    };
    let tiers = tiers(dex, p.table);
    let max_leverage = tiers.max_leverage(szi, mark);
    Row {
        coin: dex.meta(asset).map(|m| m.name.clone()).unwrap_or_default(),
        szi: myerr::szm::sz_float(szi, dex, asset),
        leverage: Leverage {
            kind: leverage.kind,
            value,
            raw_usd: usd(leverage.raw_usd),
        },
        entry_px,
        position_value: uusd(abs_ntl),
        unrealized_pnl: usd(pnl),
        return_on_equity: roe,
        liquidation_px,
        margin_used: uusd(margin),
        max_leverage,
        funding: Funding {
            all_time: usd(funding.all_time),
            since_open: usd(funding.since_open),
            since_change: usd(funding.since_change),
        },
    }
}
#[inline(never)]
pub fn rows<const N: usize>(
    it: RangeIter<'_, usize, Position>,
    mode: &Mode<'_>,
    cache: &mut SortedMap<usize, i64>,
    dex: &Dex,
    user: &Address,
) -> Vec<Row> {
    it.map(|(&asset, p)| (asset, p))
        .filter_map(|(asset, p)| {
            let size = std::num::NonZeroI64::new(p.szi)?;
            let mut source = match mode {
                Mode::Live(state) => Source::Live(state, cache),
                _ => Source::Dex(dex),
            };
            Some(filtered_row::<N>(p, size, asset, user, &mut source))
        })
        .collect()
}
