//! Replay the retained #115 wrapper outputs using their original deterministic
//! synthetic input generator (tools/action_wire_signing_digest_115.py).
use action_wire::eip712::{signing_digest, Eip712FieldValue as Word, USER_SIGNED_SCHEMAS};

struct Generator(u64);

impl Generator {
    fn new(seed: u64) -> Self {
        let mut rng = Self(seed);
        rng.next();
        rng
    }

    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 11
    }

    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        std::array::from_fn(|_| self.next() as u8)
    }
}

#[test]
fn replay_all_retained_wrapper_digests() {
    let mut cases =
        include_str!("../../../research/work-items/action-wire-signing-digest-115/cases.tsv")
            .lines()
            .skip(1);
    let actions =
        include_str!("../../../research/work-items/action-wire-signing-digest-115/actions.tsv")
            .lines()
            .skip(1);
    let mut count = 0;
    for (position, line) in actions.enumerate() {
        let spec: Vec<_> = line.split('\t').collect();
        let va = u64::from_str_radix(&spec[1][2..], 16).unwrap();
        let schema = USER_SIGNED_SCHEMAS
            .iter()
            .find(|s| s.wrapper_va == va)
            .unwrap();
        let fields = schema
            .encode_type
            .split_once('(')
            .unwrap()
            .1
            .trim_end_matches(')');
        let mut rng = Generator::new(va);
        for case in 0..70 + usize::from(position % 3 == 0) {
            let row: Vec<_> = cases.next().unwrap().split('\t').collect();
            let index = case % 70;
            if case == 70 {
                rng = Generator::new(va ^ 0x5eed);
            }
            assert_eq!(row[0], schema.action);
            assert_eq!(row[1], if case == 70 { "real" } else { "fast" });
            assert_eq!(row[2].parse::<usize>().unwrap(), index);
            let id = if index % 7 == 0 {
                rng.next() % (1 << 16)
            } else {
                1 + rng.next() % (1 << 40)
            };
            assert_eq!(id, row[4].parse::<u64>().unwrap());
            let mut cid = [0; 32];
            cid[24..].copy_from_slice(&id.to_be_bytes());
            let mut strings = vec![String::new(); fields.split(',').count()];
            let mut words = Vec::new();
            for (item, text) in fields.split(',').zip(strings.iter_mut()) {
                let (kind, name) = item.split_once(' ').unwrap();
                let w = match kind {
                    "string" => {
                        let labels = spec[3]
                            .split(';')
                            .filter_map(|x| x.split_once('='))
                            .find(|&(n, _)| n == name);
                        if let Some((_, labels)) = labels {
                            let choices: Vec<_> = labels.split('|').collect();
                            let n = rng.next() as usize % choices.len();
                            if name == "hyperliquidChain" {
                                assert_eq!(n, row[3].parse::<usize>().unwrap());
                            }
                            Word::String(choices[n])
                        } else {
                            let len = if index % 3 == 0 {
                                [0, 1, 2, 19, 20, 42, 43, 64][rng.next() as usize % 8]
                            } else {
                                rng.next() % 90
                            };
                            text.extend((0..len).map(|_| (32 + (rng.next() % 95) as u8) as char));
                            Word::String(text)
                        }
                    }
                    "address" => Word::Address(rng.bytes()),
                    "uint64" => Word::Uint64(rng.next() << (rng.next() % 20)),
                    "bool" => Word::Bool(rng.next() & 1 == 1),
                    "bytes32" => Word::Bytes32(rng.bytes()),
                    _ => panic!("unrecognized field {item}"),
                };
                words.push(w);
            }
            let expected: [u8; 32] =
                std::array::from_fn(|i| u8::from_str_radix(&row[5][2 * i..2 * i + 2], 16).unwrap());
            assert_eq!(
                signing_digest(cid, schema.encode_type, &words),
                expected,
                "{va:#x} {case}"
            );
            count += 1;
        }
    }
    assert!(cases.next().is_none());
    assert_eq!(count, 2673);
}
