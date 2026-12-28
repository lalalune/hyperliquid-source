// Daily userFees projection for node #115, collector 0x237c590.
use std::ops::RangeInclusive;
#[derive(Debug, PartialEq)]
#[repr(C)]
pub struct Row {
    pub cross: f64,
    pub add: f64,
    pub exchange: f64,
    pub day: i32,
}
/// One record per account and day per market. Markets are prefiltered by DEX mode.
/// Input lanes are cross then add, in hundredths. Totals contain spot and perp.
#[derive(Default)]
pub struct Fees {
    pub subs: Vec<([u8; 20], [u8; 20])>,
    pub double: bool,
    pub spot: Vec<(i32, [u8; 20], u64, u64)>,
    pub markets: Vec<Vec<(i32, [u8; 20], u64, u64)>>,
    pub totals: Vec<(i32, u64, u64)>,
}
/// Day numbers are relative to the Unix epoch. The reply uses 0..=14.
pub struct Query<'a> {
    pub today: &'a i32,
    pub fees: &'a Fees,
    pub user: &'a [u8; 20],
    pub range: RangeInclusive<u32>,
}

pub fn collect_daily(q: Query<'_>) -> Vec<Row> {
    gather(rows(q))
}
pub fn rows(q: Query<'_>) -> impl Iterator<Item = Row> + '_ {
    let Query {
        today,
        fees,
        user,
        range,
    } = q;
    range.rev().map(move |ago| {
        let day = (*today as i64 - ago as i64).try_into().unwrap();
        let mut a = 0u64;
        let mut c = 0u64;
        let mut e = 0u64;
        for account in std::iter::once(user).chain(
            fees.subs
                .iter()
                .filter_map(|(parent, sub)| (parent == user).then_some(sub)),
        ) {
            if let Some(&(_, _, cross, add)) = fees
                .spot
                .iter()
                .find(|(d, u, ..)| *d == day && u == account)
            {
                let factor = if fees.double { 2 } else { 1 };
                c = c.saturating_add(cross.saturating_mul(factor));
                a = a.saturating_add(add.saturating_mul(factor));
            }
            for market in &fees.markets {
                if let Some(&(_, _, cross, add)) =
                    market.iter().find(|(d, u, ..)| *d == day && u == account)
                {
                    c = c.saturating_add(cross);
                    a = a.saturating_add(add);
                }
            }
        }
        for &(d, spot, perp) in &fees.totals {
            if d == day {
                e = e
                    .saturating_add(spot.saturating_mul(if fees.double { 2 } else { 1 }))
                    .saturating_add(perp);
            }
        }
        Row {
            cross: c as f64 / 100.,
            add: a as f64 / 100.,
            exchange: e as f64 / 100.,
            day,
        }
    })
}
#[inline(never)]
pub fn gather<I: Iterator<Item = Row>>(iter: I) -> Vec<Row> {
    iter.collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ranges() {
        let fees = Fees::default();
        let run = |range| {
            collect_daily(Query {
                today: &0,
                fees: &fees,
                user: &[0; 20],
                range,
            })
        };
        let mut exhausted = 2..=2;
        exhausted.next();
        assert!(run(exhausted).is_empty());
        assert!(run(RangeInclusive::new(4, 3)).is_empty());
        assert_eq!(run(3..=3)[0].day, -3);
        assert_eq!(
            run(0..=14).iter().map(|r| r.day).collect::<Vec<_>>(),
            (-14..=0).collect::<Vec<_>>()
        );
        assert_eq!(std::mem::size_of::<Row>(), 32);
    }
    #[test]
    fn subaccounts_spot_and_saturation() {
        let fees = Fees {
            subs: vec![([1; 20], [2; 20])],
            double: true,
            spot: vec![(0, [1; 20], 5, 3)],
            markets: vec![vec![(0, [2; 20], 2, u64::MAX), (0, [3; 20], 90, 90)]],
            totals: vec![(0, 4, 9)],
        };
        let rows = collect_daily(Query {
            today: &0,
            fees: &fees,
            user: &[1; 20],
            range: 0..=0,
        });
        assert_eq!(
            rows[0],
            Row {
                day: 0,
                cross: 0.12,
                add: u64::MAX as f64 / 100.,
                exchange: 0.17
            }
        );
    }
    #[test]
    fn target_replies() {
        fn address(s: &str) -> [u8; 20] {
            std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        }
        let mut count = 0;
        for line in
            include_str!("../../../research/work-items/RE-012-i11361-user-fees-state/states.tsv")
                .lines()
                .skip(1)
        {
            let fields: Vec<_> = line.split('\t').collect();
            let inputs: std::collections::HashMap<_, _> = fields[1]
                .split(';')
                .map(|s| s.split_once('=').unwrap())
                .collect();
            let user = address(inputs["user"]);
            let today = inputs["today"].parse().unwrap();
            let mut fees = Fees::default();
            for sub in inputs["subs"].split('|').filter(|s| !s.is_empty()) {
                fees.subs.push((user, address(sub)));
            }
            let mut market = vec![];
            for entry in inputs["vlm"].split('|').filter(|s| !s.is_empty()) {
                let v: Vec<_> = entry.split(',').collect();
                market.push((
                    v[1].parse().unwrap(),
                    address(v[0]),
                    v[3].parse().unwrap(),
                    v[2].parse().unwrap(),
                ));
            }
            fees.markets.push(market);
            for entry in inputs["total"].split('|').filter(|s| !s.is_empty()) {
                let (d, t) = entry.split_once(',').unwrap();
                fees.totals
                    .push((d.parse().unwrap(), 0, t.parse().unwrap()));
            }
            let rows = collect_daily(Query {
                today: &today,
                fees: &fees,
                user: &user,
                range: 0..=14,
            });
            let expected: Vec<_> = fields[3]
                .split_once('[')
                .unwrap()
                .1
                .split_once(']')
                .unwrap()
                .0
                .split("},{")
                .collect();
            assert_eq!((rows.len(), expected.len()), (15, 15));
            for (i, (row, record)) in rows.iter().zip(expected).enumerate() {
                let read = |key: &str| {
                    record
                        .split_once(key)
                        .unwrap()
                        .1
                        .split('"')
                        .next()
                        .unwrap()
                        .parse::<f64>()
                        .unwrap()
                };
                assert_eq!(row.day, today - 14 + i as i32);
                assert_eq!(
                    [row.cross, row.add, row.exchange],
                    [
                        read("userCross\":\""),
                        read("userAdd\":\""),
                        read("exchange\":\"")
                    ],
                    "{} day {}",
                    fields[0],
                    row.day
                );
                count += 1;
            }
        }
        assert_eq!(count, 150);
    }
}
