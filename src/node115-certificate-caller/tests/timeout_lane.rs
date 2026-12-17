use node115_certificate_caller::{replay_timeout_ring, replay_timeout_tree, timeout_lane};
use node115_nested_certificate_decision::{
    Context, StakeSetProvider,
    recover::Secp256k1,
    stake::{StakeMap, StakeSet},
};
use std::cell::Cell;

struct Provider(StakeSet);
impl StakeSetProvider for Provider {
    fn stake_set(&self, _: &Context, round: u64) -> Option<&StakeSet> {
        assert_eq!(round, 81);
        Some(&self.0)
    }
}

fn hex<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

struct Curve {
    calls: Cell<usize>,
    case: u8,
}
impl Secp256k1 for Curve {
    fn recover(&self, r: &[u8; 32], s: &[u8; 32], id: u8, digest: &[u8; 32]) -> Option<[u8; 64]> {
        let i = self.calls.get();
        self.calls.set(i + 1);
        assert_eq!(r, &std::array::from_fn(|k| (64 * i + 31 - k) as u8));
        assert_eq!(s, &std::array::from_fn(|k| (64 * i + 63 - k) as u8));
        assert_eq!(id, i as u8);
        assert_eq!(
            digest,
            &hex([
                "2f59d03043fd74002a2c446b8ce52be50c3126218ede7ccc1011ffa7c5598790",
                "65c38fa804f97a304103f14116cd927832700cc36fd10da5011a8dd6616cc80c"
            ][i])
        );
        match (self.case, i) {
            (1, 0) | (2, 1) => None,
            (3, 1) => Some([55; 64]),
            _ => Some(std::array::from_fn(|k| (64 * i + k) as u8)),
        }
    }
}

#[test]
fn timeout_lane_records() {
    let keys: [[_; 20]; 2] = [
        hex("5cd71875c4d0ab1708a380e03fefc3a28aa24831"),
        hex("0dd7a2c3c4d2125a61a98301a4b46d88eec1ffe3"),
    ];
    let set = Provider(StakeSet {
        stakes: StakeMap::tree(keys.map(|k| (k, 1))),
        validators: keys.into(),
        validator_count: 2,
    });
    let context = Context {
        pair: [1 << 32, u64::MAX],
        quorum_fraction_bits: 0,
    };
    for tree in [false, true] {
        for case in 0..=6 {
            let curve = Curve {
                case,
                calls: Cell::new(0),
            };
            let mut tc = [0; 144];
            for (i, x) in [
                (48, 251u64),
                (64, 81),
                (104, if tree { 1 << 63 } else { 2 }),
                (112, if tree { 1 } else { 4096 }),
                (120, if tree { 0 } else { 1 }),
                (128, 2),
                (136, 65536),
            ] {
                tc[i..i + 8].copy_from_slice(&x.to_le_bytes());
            }
            let mut leaf = [0; 0x458];
            leaf[0x456] = 2;
            let mut slots = [[0; 104]; 2];
            for (i, key) in keys.iter().enumerate() {
                let row = &mut slots[1 - i];
                row[..20].copy_from_slice(key);
                row[24..32].copy_from_slice(&(250 + i as u64).to_le_bytes());
                for k in 0..64 {
                    row[32 + k] = (64 * i + k) as u8;
                }
                row[96] = match (case, i) {
                    (4, 0) | (5, 1) => 34,
                    (_, 0) => 27,
                    _ => 36,
                };
                leaf[0x378 + i * 20..][..20].copy_from_slice(key);
                leaf[i * 80..][..73].copy_from_slice(&row[24..97]);
            }
            let mut out = [42; 72];
            let high = |dst: &mut [u8; 72], _: &[u8; 104], _: u64| {
                dst[0] = if case == 6 { 5 } else { 46 };
            };
            let scratch = std::array::from_fn(|k| k as u8);
            let reduce = timeout_lane(&curve, scratch);
            if tree {
                replay_timeout_tree(
                    &mut out,
                    &tc,
                    0,
                    &context,
                    &set,
                    [0; 72],
                    &[&leaf],
                    high,
                    reduce,
                )
            } else {
                replay_timeout_ring(
                    &mut out, &tc, 0, &context, &set, [0; 72], &slots, high, reduce,
                )
            }
            .unwrap();
            assert_eq!(curve.calls.get(), [2, 1, 2, 2, 0, 1, 0][case as usize]);
            if case == 6 {
                assert_eq!(out[0], 5);
                continue;
            }
            let mut expected = if case == 0 { [42; 72] } else { scratch };
            expected[0] = if case == 0 { 46 } else { 9 };
            assert_eq!(out, expected);
        }
    }
}
