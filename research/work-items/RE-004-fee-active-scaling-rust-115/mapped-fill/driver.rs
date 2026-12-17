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
        let [key, marker, mode, h1, h2] = std::array::from_fn(|_| w.next().unwrap());
        let mut rows = Vec::with_capacity(4);
        let mut controls = [255; 32];
        let mut buckets = [0; 16];
        let mut aggregate = VolumeIndex::default();
        let mut book = VolumeTable {
            controls: &mut controls,
            buckets: &mut buckets,
            growth: 14,
            items: 0,
            rows: &mut rows,
        };
        if mode > 0 {
            book.resolve([1; 20], h1).unwrap();
            book.rows[0].volume.totals = [u64::MAX; 2];
            if mode == 2 {
                book.items = 0;
            }
            if mode == 3 {
                book.items = 2;
            }
        }
        let result = volume.apply_mapped(
            key as u32,
            marker as u8,
            &mut book,
            &mut aggregate,
            |user| {
                print!("H{} ", user[0]);
                [h1, h2][user[0] as usize - 1]
            },
            |kind, old| {
                print!("O{kind:?},{old} ");
                if mode == 4 {
                    Err(IndexStop::Diagnostic(kind))
                } else {
                    Ok(())
                }
            },
        );
        match result {
            Ok(()) => print!("done "),
            Err(MappedStop::Table(TableStop::EntryBounds(i))) => print!("bounds{i} "),
            Err(MappedStop::Volume(IndexStop::Diagnostic(_))) => print!("halt "),
            Err(e) => panic!("{e:?}"),
        }
        print!(
            "{:?} {} {} {:?} {:?}",
            ledger.cells, book.growth, book.items, book.controls, book.buckets
        );
        for u in book.rows.iter() {
            print!(" {} {} {:?}", u.user[0], u.hash, u.volume.totals);
            show(&u.volume.rows);
        }
        show(&aggregate);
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
