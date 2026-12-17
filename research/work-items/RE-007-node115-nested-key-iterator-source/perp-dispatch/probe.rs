#[allow(dead_code)]
mod fixtures {
    include!("../queued-events/probe.rs");
    use node115_oracle_nested_keys::{dispatch::Venue, perpetual::*};
    fn case(index: u8, wanted: u64, skip: bool, mode: u8, fail: usize) {
        let repeats = 3;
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
        let assets: Vec<_> = ["AAA", "B", "XYZ", "END"]
            .into_iter()
            .enumerate()
            .map(|(i, name)| {
                [
                    Asset {
                        name,
                        size_decimals: if mode == 1 && i == 3 { 7 } else { i as u8 },
                    },
                    Asset {
                        name: "",
                        size_decimals: 6,
                    },
                ]
            })
            .collect();
        let markets: Vec<_> = assets
            .iter()
            .enumerate()
            .map(|(i, rows)| Market {
                id: if mode == 2 && i == 1 { 99 } else { i as u64 },
                assets: if mode == 3 && i == 0 { &[] } else { rows },
            })
            .collect();
        let mut events = vec![];
        let mut requests = vec![];
        let result = node115_oracle_nested_keys::perpetual::dispatch(
            &markets,
            &mut state,
            wanted,
            std::array::from_fn(|i| i as u8),
            |event| {
                Venue::Perpetual { markets: 4 }.append_event(&mut events, event, |_, layout| {
                    requests.push(layout.size());
                    requests.len() != fail
                })
            },
        );
        print!("{index} {wanted} {} {mode} {fail} ", skip as u8);
        match result {
            Ok(()) => print!("ok"),
            Err(DispatchError::Market(i)) => print!("market{i}"),
            Err(DispatchError::Build(e)) => print!("{e:?}"),
            Err(DispatchError::Append(_)) => print!("null"),
            _ => panic!(),
        }
        for size in requests {
            print!(" {size}")
        }
        for e in events {
            let s = e.status;
            print!(
                " |{} {} {} {} {} {} ",
                e.tag,
                e.reason,
                e.key,
                bytes(&e.moment),
                bytes(&e.address),
                s.symbol
            );
            let mut out = vec![];
            out.extend(u64::from(s.price.is_some()).to_le_bytes());
            if let Some(p) = s.price {
                out.extend(p.to_le_bytes());
            }
            if let Some((p, t)) = s.trigger {
                out.extend(p.to_le_bytes());
                out.push(t)
            } else {
                out.push(2)
            }
            for x in s.sizes.into_iter().chain([s.scaled]) {
                out.extend(x.to_le_bytes())
            }
            out.extend(s.minutes.to_le_bytes());
            out.extend(s.word.to_le_bytes());
            out.extend(s.tail);
            out.extend(s.flags);
            print!("{}", bytes(&out));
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
    pub fn run_all() {
        for index in [0, 2] {
            for wanted in [0, 1, 2, 9999, 10000, 10001, 20000, 30000, 40000, u64::MAX] {
                for skip in [false, true] {
                    for mode in 0..=3 {
                        for fail in 0..=if mode == 0 && wanted == 10000 && !skip {
                            3
                        } else {
                            0
                        } {
                            case(index, wanted, skip, mode, fail);
                            println!();
                        }
                    }
                }
            }
        }
    }
}
fn main() {
    fixtures::run_all()
}
