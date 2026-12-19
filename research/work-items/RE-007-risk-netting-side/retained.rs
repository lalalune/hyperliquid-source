// SPDX-License-Identifier: MIT
use node115_overflow_event::overflow_event::{last_site, reset};
use std::cell::RefCell;
fn observed() -> u32 {
    match last_site(Kind::K0) {
        None => 0,
        Some(site) => {
            assert_eq!(site.file, file!());
            site.line
        }
    }
}
fn record() {
    let line = observed();
    assert_ne!(line, 0);
    TRACE.with_borrow_mut(|v| v.push(line));
}
thread_local! {static TRACE:RefCell<Vec<u32>>=RefCell::new(Vec::new());}
fn main() {
    use std::io::BufRead;
    std::panic::set_hook(Box::new(|_| {}));
    overflow_event(Kind::K10);
    let other = last_site(Kind::K10).unwrap();
    if std::env::args().nth(1).as_deref() == Some("sides") {
        sides();
        assert_eq!(last_site(Kind::K10), Some(other));
        return;
    }
    let mut previous = 0;
    for line in std::io::stdin().lock().lines() {
        let row = line.unwrap();
        let [mode, divisor, acc, size, a, b, c, d, e, price, delta, cash, floor, cap]: [i128; 14] =
            row.split_whitespace()
                .map(|x| x.parse().unwrap())
                .collect::<Vec<_>>()
                .try_into()
                .unwrap();
        let lev = std::num::NonZeroU32::new(divisor as u32).unwrap();
        let leverage = match mode {
            0 => Leverage::Cross(lev),
            1 => Leverage::Isolated {
                leverage: lev,
                raw_usd: acc as i64,
            },
            _ => unreachable!(),
        };
        let row = Position {
            leverage,
            size: size as i64,
            fields: [a as u64, b as u64, c as u64, d as u64],
            table: e as u32,
        };
        assert_eq!(observed(), previous);
        let result = std::panic::catch_unwind(|| {
            math::transition(
                row,
                price as u64,
                delta as i64,
                cash as i64,
                floor as i64,
                cap as u64,
            )
        });
        match result {
            Ok(Some((p, r))) => {
                let (m, q, z) = match p.leverage {
                    Leverage::Cross(x) => (0, x.get(), 0),
                    Leverage::Isolated {
                        leverage: x,
                        raw_usd,
                    } => (1, x.get(), raw_usd),
                };
                let [v, w, x, y] = p.fields;
                print!("ok {r} {m} {q} {z} {} {v} {w} {x} {y} {}", p.size, p.table);
            }
            Ok(None) => print!("err"),
            Err(p) => {
                assert!(p
                    .downcast_ref::<String>()
                    .unwrap()
                    .contains("TryFromIntError"));
                print!("panic")
            }
        }
        let trace = TRACE.take();
        previous = trace.last().copied().unwrap_or(previous);
        assert_eq!(observed(), previous);
        assert_eq!(last_site(Kind::K10), Some(other));
        println!("|{:?}|{}", trace, previous);
    }
    reset();
    assert_eq!(observed(), 0);
    assert_eq!(last_site(Kind::K10), None);
}
