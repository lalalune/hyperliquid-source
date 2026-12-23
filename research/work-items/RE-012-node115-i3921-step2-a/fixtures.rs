// SPDX-License-Identifier: MIT
//! Run the independently built filter with the fixed helper returns of traces.py.
#![forbid(unsafe_code)]
use myerr::model::*;
use mylib::row::*;
use std::collections::VecDeque;
use std::io::BufRead;

fn dex(mark: u64, name: &str, decimals: u8) -> Dex {
    Dex {
        universe: vec![Meta {
            name: name.to_owned(),
            pad: [0; 5],
            sz_decimals: decimals,
            pad2: [0; 2],
        }],
        index: 1,
        a: [0; 7],
        b: [0; 30],
        oracle: vec![Ctx {
            a: [0; 4],
            mark,
            b: [0; 7],
        }],
        c: [0; 118],
    }
}

fn run(line: &str) -> String {
    let mut parts = line.split('\t');
    let live = parts.next() == Some("0");
    let kind = if parts.next() == Some("0") {
        Kind::Cross
    } else {
        Kind::Isolated
    };
    let size: i64 = parts.next().unwrap().parse().unwrap();
    let mark = parts.next().unwrap().parse().unwrap();
    let entry = parts.next().unwrap().parse().unwrap();
    let raw_usd = parts.next().unwrap().parse().unwrap();
    let dec = parts.next().unwrap().parse().unwrap();
    let coin = parts.next().unwrap();
    let direct = if live {
        dex(0, "unused", 0)
    } else {
        dex(mark, coin, dec)
    };
    let state = State {
        a: [0; 614],
        dexes: if live {
            vec![dex(0, "unused", 0), dex(mark, coin, dec)]
        } else {
            vec![]
        },
        b: [0; 3],
    };
    let mode = if live {
        Mode::Live(&state)
    } else {
        Mode::Other(&direct)
    };
    let position = |szi| Position {
        leverage: Leverage {
            kind,
            value: 5.try_into().unwrap(),
            raw_usd,
        },
        szi,
        funding: Funding {
            all_time: 11,
            since_open: -22,
            since_change: 33,
        },
        entry,
        table: 73,
    };
    // The sentinel asset cannot index either fixture. Flat rows must drop first.
    let input = VecDeque::from([
        (usize::MAX, position(0)),
        (10000, position(size)),
        (usize::MAX, position(0)),
    ]);
    let mut cache = SortedMap::Small(VecDeque::new());
    let address = std::array::from_fn(|i| (i + 1) as u8);
    let rows = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        rows::<2>(
            RangeIter::Small(input.iter()),
            &mode,
            &mut cache,
            &direct,
            &address,
        )
    }));
    let Ok(rows) = rows else {
        return "panic".into();
    };
    assert_eq!(rows.len(), usize::from(size != 0));
    let Some(row) = rows.first() else {
        return "None".into();
    };
    assert_eq!(row.coin, coin);
    let optional = |x: Option<f64>| x.map_or_else(|| "-".into(), |v| v.to_bits().to_string());
    let fields = [
        row.leverage.raw_usd,
        row.szi,
        row.position_value,
        row.unrealized_pnl,
        row.return_on_equity,
        row.margin_used,
        row.funding.all_time,
        row.funding.since_open,
        row.funding.since_change,
    ];
    format!(
        "{} {} {} {} {} {}",
        optional(row.entry_px),
        optional(row.liquidation_px),
        row.leverage.kind as u32,
        row.leverage.value,
        fields.map(|v| v.to_bits().to_string()).join(" "),
        row.max_leverage
    )
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for line in std::io::stdin().lock().lines() {
        println!("{}", run(&line.unwrap()));
    }
}
