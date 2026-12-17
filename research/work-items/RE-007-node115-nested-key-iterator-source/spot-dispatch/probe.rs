#[allow(dead_code)]
mod fixtures {
    include!("../queued-events/probe.rs");
    use node115_oracle_nested_keys::{dispatch::Venue, spot::*};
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
        let pairs = [Pair { base: 0, quote: 1 }, Pair { base: 0, quote: 1 }];
        let tokens = [
            Token {
                size_decimals: 3,
                wei_decimals: 8,
            },
            Token {
                size_decimals: 1,
                wei_decimals: if mode == 8 { 2 } else { 8 },
            },
        ];
        let tables = Tables {
            pairs: &pairs,
            tokens: if mode == 7 { &tokens[..1] } else { &tokens },
        };
        let id = if mode == 6 { u64::MAX } else { 25 };
        let mut series = Series {
            by_token: Default::default(),
            sides: Default::default(),
        };
        if mode != 0 {
            series.by_token.insert(u64::from(mode == 1), id);
        }
        if mode != 2 {
            series.sides.insert(
                id.wrapping_add(u64::from(mode == 3)),
                match mode {
                    4 => [1, 2],
                    5 => [1, 0],
                    6 | 9 => [0, 0],
                    _ => [0, 1],
                },
            );
        }
        let mut events = vec![];
        let mut requests = vec![];
        let result = tables.dispatch(
            &series,
            &mut state,
            wanted,
            std::array::from_fn(|i| i as u8),
            |event| {
                Venue::Spot.append_event(&mut events, event, |_, layout| {
                    requests.push(layout.size());
                    requests.len() != fail
                })
            },
        );
        print!("{index} {wanted} {} {mode} {fail} ", skip as u8);
        match result {
            Ok(()) => print!("ok"),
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
        for index in [1, 3] {
            for wanted in 0..=2 {
                for skip in [false, true] {
                    for mode in 0..=9 {
                        for fail in 0..=if mode == 5 && wanted == 1 && !skip {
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
