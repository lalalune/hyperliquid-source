// Reuse the queued-events fixture constructors and state encoders.
#[allow(dead_code)]
mod fixtures {
    include!("../queued-events/probe.rs");
    use node115_oracle_nested_keys::dispatch::{Book, Event, Stop, Venue, dispatch_events};

    pub fn case(
        index: u8,
        wanted: u64,
        skip: bool,
        repeats: usize,
        mut append: impl FnMut(Event) -> Result<(), usize>,
    ) {
        let mut state = State {
            pending: BinaryHeap::new(),
            live: groups(3, 3, |a, b| {
                let mut raw: [u8; 104] = std::array::from_fn(|j| a + b + j as u8);
                raw[34] = b % 2;
                raw[..8].copy_from_slice(&wanted.to_le_bytes());
                std::array::from_fn(|i| u64::from_le_bytes(raw[i * 8..][..8].try_into().unwrap()))
            }),
            filtered: groups(1, 1, |a, _| {
                let mut raw: [u8; 88] = std::array::from_fn(|j| a + j as u8);
                raw[8] = a % 2;
                let word = |i: usize| u64::from_le_bytes(raw[i * 8..][..8].try_into().unwrap());
                Value {
                    prefix: [word(0), word(1)],
                    selection: if skip { 39999 } else { wanted },
                    suffix: std::array::from_fn(|i| word(i + 3)),
                }
            }),
        };
        let mut items = vec![(4, 1), (1, 0)];
        for x in 1..=3 {
            for k in 1..=3 {
                items.extend(std::iter::repeat_n((x, k), repeats));
            }
        }
        for (i, (x, key)) in items.into_iter().enumerate() {
            state.pending.push(Reverse(Pending {
                address: [x; 20],
                key,
                stamp: (
                    [-2, 1, 3][i % 3].try_into().unwrap(),
                    (i % 2) as u32,
                    i as u32,
                ),
            }));
        }
        let venue = if index % 2 == 0 {
            Venue::Perpetual { markets: 4 }
        } else {
            Venue::Spot
        };
        let result: Result<(), Stop<usize>> = dispatch_events(
            &mut state,
            wanted,
            venue,
            std::array::from_fn(|i| i as u8),
            |book, row| {
                let market = match book {
                    Book::Spot => -1,
                    Book::Market(i) => i as i64,
                };
                let (tag, body, last) = match row {
                    Taken::Filtered(v) => (0, filtered(v), v.suffix[7] >> 56),
                    Taken::Live(v) => (1, hex(v), v[12] >> 56),
                };
                print!(" {tag}:{market}:{body}");
                std::array::from_fn(|j| last as u8 + tag + j as u8)
            },
            |event| {
                let front = hex(&[event.tag]) + &bytes(&event.status) + &hex(&[event.reason]);
                let back = hex(&[event.key]) + &bytes(&event.moment) + &bytes(&event.address);
                append(event)?;
                print!("/{front}/{back}");
                Ok(())
            },
        );
        match result {
            Ok(()) => print!(" ok"),
            Err(Stop::Market(i)) => print!(" market{i}"),
            Err(Stop::Append(size)) => print!(" null{size}"),
            Err(Stop::Missing) => panic!(),
        }
        show(state.filtered, filtered);
        show(state.live, |v| hex(v));
        for Reverse(p) in state.pending.as_slice() {
            let mut raw = p.key.to_le_bytes().to_vec();
            raw.extend(p.stamp.0.get().to_le_bytes());
            raw.extend(p.stamp.1.to_le_bytes());
            raw.extend(p.stamp.2.to_le_bytes());
            raw.extend(p.address);
            print!(" {}", bytes(&raw));
        }
    }
}
fn main() {
    for i in 0..4 {
        for w in [0, 9999, 10000, 39999, 40000, u64::MAX] {
            for skip in [false, true] {
                for n in 1..=3 {
                    print!("{i} {w} {} {n}", skip as u8);
                    fixtures::case(i, w, skip, n, |_| Ok(()));
                    println!();
                }
            }
        }
    }
}
