#![forbid(unsafe_code)]
pub mod row {
    use myerr::model::*;

    pub enum Source<'a> {
        Live(&'a State, &'a mut SortedMap<usize, i64>),
        Dex(&'a Dex),
    }
    impl<'a> Source<'a> {
        #[inline]
        pub fn resolve(&mut self, user: Address, dex: usize, cross: bool) -> (&Dex, Option<i64>) {
            match self {
                Source::Dex(dex) => (dex, None),
                Source::Live(state, cache) => {
                    let value = if cross {
                        *cache.get_or_insert_with(dex, || state.account_value(user, dex))
                    } else {
                        0
                    };
                    (state.dex(dex).unwrap(), Some(value))
                }
            }
        }
    }
    pub struct Row {
        pub coin: String,
        pub szi: f64,
        pub leverage: Leverage<f64>,
        pub entry_px: Option<f64>,
        pub position_value: f64,
        pub unrealized_pnl: f64,
        pub return_on_equity: f64,
        pub liquidation_px: Option<f64>,
        pub margin_used: f64,
        pub max_leverage: u8,
        pub funding: Funding<f64>,
    }
    #[inline]
    fn usd(v: i64) -> f64 {
        v as f64 / 1e6
    }
    #[inline]
    fn uusd(v: u64) -> f64 {
        v as f64 / 1e6
    }

    pub fn position_row<const N: usize>(
        p: &Position,
        asset: usize,
        user: Address,
        source: &mut Source<'_>,
    ) -> Row {
        let szi = p.szi;
        let Position {
            leverage,
            funding,
            entry,
            ..
        } = *p;
        let (dex, account) = source.resolve(user, asset / 10_000, leverage.kind == Kind::Cross);
        let mark = dex.mark(asset);
        let ntl = i64::try_from(mark)
            .ok()
            .and_then(|m| m.checked_mul(szi))
            .unwrap();
        let pnl = if szi == 0 || myerr::pxm::is_zero(entry) {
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
        let liquidation_px = account.and_then(|a| liquidation(p, asset, user, dex, a, ntl));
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
    pub fn drain<const N: usize>(mut r: RangeIter<'_, u64, Tier>) -> u8 {
        let mut n = 0;
        while let Some(x) = r.next_back() {
            n ^= x.1.max_leverage
        }
        n ^ r.next_back().map_or(1, |x| x.1.max_leverage)
    }

    pub enum Mode<'a> {
        Live(&'a State),
        Other(&'a Dex),
    }
    #[inline(never)]
    pub fn rows<const N: usize>(
        it: RangeIter<'_, usize, Position>,
        mode: &Mode<'_>,
        cache: &mut SortedMap<usize, i64>,
        dex: &Dex,
        user: &Address,
    ) -> Vec<Row> {
        it.map(|(&asset, p)| (asset, p)).filter_map(|(asset, p)| {
            if p.szi == 0 {
                return None;
            }
            let mut source = match mode {
                Mode::Live(state) => Source::Live(state, cache),
                _ => Source::Dex(dex),
            };
            Some(position_row::<N>(p, asset, *user, &mut source))
        })
        .collect()
    }
}
