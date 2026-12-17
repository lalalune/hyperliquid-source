use node115_fee_active_scaling::*;
use std::io::{self, BufRead};

struct Empty;
impl FillProbe for Empty {
    fn entry(&mut self, _: u64) -> (u8, u64) {
        unreachable!()
    }
    fn linked(&mut self, _: u64) -> (u8, u64) {
        unreachable!()
    }
}
struct Ledger {
    cells: [u64; 2],
    stop: u64,
}
impl FillLedger for Ledger {
    type Stop = ();
    fn fill_word(&mut self, user: &[u8; 20], key: u64) -> Result<&mut u64, ()> {
        let id = user[0];
        print!("L{id},{key} ");
        if self.stop == id as u64 {
            return Err(());
        }
        Ok(&mut self.cells[id as usize - 1])
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut w = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [sel, owner, quote, price, a, b, stop, dst, context] =
            std::array::from_fn(|_| w.next().unwrap());
        let mut pair = [[0; 296]; 2];
        for row in &mut pair {
            for chunk in row.chunks_exact_mut(8) {
                chunk.copy_from_slice(&w.next().unwrap().to_le_bytes());
            }
        }
        let input = FillInput {
            pair: &pair,
            header: FillHeader {
                price,
                index: 1,
                multiplier: 3,
            },
            select_second: sel as u8,
            context,
        };
        let market = FillMarket {
            table: &[[0; 4], [owner, quote, 0, 0]],
            fifth_keys: &[2],
            classification: FillClassification {
                sorted_keys: &[1],
                entries: &[],
                linked_count: 0,
            },
            factor: 0.5,
        };
        let pricing = FillPricing {
            quote_keys: &[1],
            base_keys: &[1, 2],
            values: &[(0, 7), (1, 11), (2, 3000000)],
            decimals: &[[1, 2]; 4],
        };
        let mut ledger = Ledger {
            cells: [a, b],
            stop,
        };
        let result = input.dispatch(
            &pricing,
            &market,
            &mut Empty,
            &mut ledger,
            |user, old| {
                let id = user[0];
                print!("O{id},{old} ");
                if stop == id as u64 + 2 {
                    Err(())
                } else {
                    Ok(())
                }
            },
            (
                |size| {
                    print!("A{size} ");
                    dst
                },
                |d, s, n| print!("C{d},{s},{n} "),
            ),
        );
        let (volume, call) = result.unwrap();
        if call.is_some() {
            print!("D ")
        }
        let [key, marker, seed, halt] = std::array::from_fn(|_| w.next().unwrap());
        let small = halt >= 8;
        let halt = halt % 8;
        let mut book = IndexedVolumes::default();
        let mut rows = || {
            let n = w.next().unwrap();
            let iter = (0..n).map(|_| {
                (
                    std::num::NonZeroI32::new(w.next().unwrap() as i32).unwrap(),
                    [w.next().unwrap(), w.next().unwrap()],
                )
            });
            if small {
                VolumeIndex::Tree(iter.collect())
            } else {
                VolumeIndex::Ring(iter.collect())
            }
        };
        for id in 1..=2 {
            book.users.insert(
                [id; 20],
                UserVolume {
                    totals: [seed, if small { seed } else { id as u64 }],
                    rows: rows(),
                },
            );
        }
        book.aggregate = rows();
        assert_eq!(w.next(), None);
        match volume.apply(key as u32, marker as u8, &mut book, |kind, old| {
            print!("O{kind:?},{old} ");
            if matches!(
                (halt, kind),
                (1, VolumeWord::AggregateScaled | VolumeWord::AggregateRaw)
                    | (2, VolumeWord::UserScaled)
                    | (3, VolumeWord::UserRaw)
                    | (4, VolumeWord::Key(_))
            ) {
                return Err(IndexStop::Diagnostic(kind));
            }
            Ok(())
        }) {
            Ok(()) => print!("done "),
            Err(IndexStop::Diagnostic(_)) if halt != 0 => print!("halt "),
            Err(e) => panic!("{e:?}"),
        }
        print!("{:?}", ledger.cells);
        for u in book.users.values() {
            print!(" {:?}", u.totals);
            show(&u.rows);
        }
        show(&book.aggregate);
        println!();
    }
}
fn show(rows: &VolumeIndex) {
    let emit = |key: std::num::NonZeroI32, words: [u64; 2]| {
        print!(" {} {} {}", key.get() as u32, words[0], words[1])
    };
    match rows {
        VolumeIndex::Ring(rows) => {
            print!(" R");
            for &(k, w) in rows {
                emit(k, w);
            }
        }
        VolumeIndex::Tree(rows) => {
            print!(" T");
            for (&k, &w) in rows {
                emit(k, w);
            }
        }
    }
}
