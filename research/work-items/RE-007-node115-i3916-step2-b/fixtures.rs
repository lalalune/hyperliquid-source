//! MIT. Bounded synthetic rows for the native Rust executable only.
use super::*;
use px::{Book, OraclePx};
use std::io::{self, BufRead};
use std::mem::{offset_of, size_of};
use std::panic;
use std::sync::atomic::{AtomicUsize, Ordering};

static PANIC: AtomicUsize = AtomicUsize::new(0);

fn numbers(input: &str) -> Vec<u64> {
    input
        .split(',')
        .filter(|s| *s != "-")
        .map(|s| s.parse().unwrap())
        .collect()
}

fn side(price: u64, initial: Option<u64>) -> px::Side {
    use funding::{Level, Slot};
    // A zero input represents an empty side. The final level has two linked orders.
    let mut levels = Vec::new();
    let mut orders = Vec::new();
    if let Some(prior) = initial {
        levels.push(Level {
            signed_price: -(prior as i64),
            head: Some(0),
        });
        orders.push(Slot::Order {
            quantity: 1,
            next: None,
        });
    }
    if price > 0 {
        levels.push(Level {
            signed_price: -(price as i64),
            head: Some(orders.len()),
        });
        orders.push(Slot::Order {
            quantity: 3,
            next: Some(orders.len() + 1),
        });
        orders.push(Slot::Order {
            quantity: 13,
            next: None,
        });
    }
    px::Side {
        levels: levels.into_boxed_slice(),
        orders: orders.into_boxed_slice(),
    }
}

pub fn run() {
    assert_eq!(offset_of!(Book, first), 0xa8);
    assert_eq!(offset_of!(Book, second), 0xc8);
    assert_eq!(offset_of!(Ctx, target), 0x148);
    assert_eq!(size_of::<Book>(), 288);
    assert_eq!(size_of::<OraclePx>(), 96);
    assert_eq!(size_of::<(u64, Mark)>(), 24);
    assert_eq!(offset_of!(Ctx, directional), 0x168);
    assert_eq!(size_of::<Option<px::Quote>>(), 24);
    // Only one failing id per failing case. Keep diagnostic paths local.
    panic::set_hook(Box::new(|p| {
        let source = p.location().unwrap().file();
        PANIC.store(
            if source.ends_with("fold.rs") {
                1
            } else if source.ends_with("px.rs") {
                2
            } else {
                3
            },
            Ordering::SeqCst,
        );
    }));
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let f: Vec<_> = line.split_whitespace().collect();
        let n = |i: usize| f[i].parse::<usize>().unwrap();
        let table: Vec<_> = f[8..].iter().map(|s| numbers(s)).collect();
        let books = Books(
            table
                .iter()
                .take(n(2))
                .map(|row| Book {
                    prefix: [0; 21],
                    first: side(row[1], row.get(3).copied()),
                    second: side(row[2], None),
                    tail: [0; 7],
                })
                .collect(),
        );
        let oracle = Oracle(
            table
                .iter()
                .take(n(3))
                .map(|row| OraclePx {
                    px: row[0],
                    rest: [0; 11],
                })
                .collect(),
        );
        let ctx = Ctx {
            prefix: [0; 41],
            target: 300,
            attenuated: numbers(f[5]).into_iter().collect(),
            directional: n(4) != 0,
        };
        let params = Params {
            group: n(1) as u64,
            decimals: vec![6; table.len()],
        };
        let skip = numbers(f[6]).into_iter().collect();
        let ids = numbers(f[7]);
        PANIC.store(0, Ordering::SeqCst);
        let result = panic::catch_unwind(|| collect(ids, &skip, &books, &ctx, &oracle, &params));
        print!("{}", f[0]);
        match result {
            Ok(rows) => {
                for (asset, mark) in rows {
                    let (tag, word) = match mark {
                        Mark::Computed(x) => (0, x.to_bits()),
                        Mark::Oracle(x) => (1, x),
                    };
                    print!(" {asset}/{tag}/{word:016x}");
                }
            }
            Err(_) => print!(" panic-{}", PANIC.load(Ordering::SeqCst)),
        }
        println!();
    }
}
