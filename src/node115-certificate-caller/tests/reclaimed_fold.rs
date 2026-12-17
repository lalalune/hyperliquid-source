use node115_certificate_caller::{replay_timeout_ring_join, timeout_local_bridge};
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

const VECTORS: [(&str, &str); 7] = [
    (
        "f0207a0a3e31ae0839497a5ac6d4252dfc35577f",
        "407ce81068bc754d3a495a3c15d287c166b63ece95371287370bbb63653e24a1",
    ),
    (
        "440e462f2713a6b9a83e6da870a52efe84aa3aff",
        "30456518dd05c9ecb25cb299fcad71ac5ef5adccce89bd1776916a5c0b39d028",
    ),
    (
        "164972d9a5eb870d6a8da41033a5f16f3fa1535c",
        "2f2411788354c684ef49a27ab36f0dab2a21dcfea332ddae13ac64af05dae705",
    ),
    (
        "5ec7529be23fdfd2c28075be3e06dcab3c7d62c5",
        "c9565d93c5679eda2ea1f3968c0797cf5f2fe40659e1a48ebb4799c770194f30",
    ),
    (
        "bf277e66e21326baa03d3099c4cc55bd58745bcd",
        "070d517c9d7cdf9a0ae00cf70ebe0040abee0cd8c10371cc6b49c18d77e75f53",
    ),
    (
        "bda1808e531df89e0dd1c6669ee9d11b29dde543",
        "06e102fe2a30de3b7f2f08622ac79e763886c37f7a7355c5e95e819d1364fe54",
    ),
    (
        "93f4152848cc0c3f2cb584e9399ba397fb5f1314",
        "159bc4530d5e1cc3e9301893689ce8a59b0ea66dbb4f7ca06f8474fd9b227ed1",
    ),
];
struct Curve {
    calls: Cell<usize>,
    fail: usize,
    order: [usize; 7],
}
impl Secp256k1 for Curve {
    fn recover(&self, r: &[u8; 32], s: &[u8; 32], id: u8, digest: &[u8; 32]) -> Option<[u8; 64]> {
        let i = self.calls.get();
        self.calls.set(i + 1);
        let byte = (self.order[i] + 1) as u8;
        assert_eq!((*r, *s, id), ([byte; 32], [byte; 32], 0));
        assert_eq!(*digest, hex(VECTORS[self.order[i]].1));
        (i != self.fail).then_some([byte; 64])
    }
}

fn fixture() -> (Provider, Context, [u8; 144], [[u8; 104]; 7]) {
    let keys = VECTORS.map(|(addr, _)| hex::<20>(addr));
    let provider = Provider(StakeSet {
        stakes: StakeMap::tree(keys.map(|k| (k, 1))),
        validators: keys.into(),
        validator_count: 7,
    });
    let ctx = Context {
        pair: [1 << 32, u64::MAX],
        quorum_fraction_bits: 0,
    };
    let mut tc = [0; 144];
    for (at, x) in [
        (48, 256u64),
        (64, 81),
        (104, 7),
        (112, 4096),
        (120, 2),
        (128, 7),
        (136, 65536),
    ] {
        tc[at..at + 8].copy_from_slice(&x.to_le_bytes());
    }
    let mut slots = [[0; 104]; 7];
    for (i, k) in keys.iter().enumerate() {
        let row = &mut slots[(2 + i) % 7];
        row[..20].copy_from_slice(k);
        row[24..32].copy_from_slice(&(250 + i as u64).to_le_bytes());
        row[32..96].fill(i as u8 + 1);
        row[96] = 27;
    }
    (provider, ctx, tc, slots)
}

#[test]
fn recursive_reclaim() {
    let (provider, ctx, tc, slots) = fixture();
    for (workers, leaves) in [
        (1, &[(4304, 2), (4512, 3), (4096, 1), (4200, 1)][..]),
        (
            2,
            &[
                (4304, 1),
                (4408, 1),
                (4512, 1),
                (4616, 2),
                (4096, 1),
                (4200, 1),
            ],
        ),
        (
            4,
            &[
                (4304, 1),
                (4408, 1),
                (4512, 1),
                (4616, 1),
                (4720, 1),
                (4096, 1),
                (4200, 1),
            ],
        ),
    ] {
        for fail in 0..=7 {
            let curve = Curve {
                calls: Cell::new(0),
                fail,
                order: [0, 1, 2, 3, 4, 5, 6],
            };
            let mut seen = Vec::new();
            let mut out = [99; 72];
            replay_timeout_ring_join(
                &mut out,
                &tc,
                0,
                &ctx,
                &provider,
                [0; 72],
                &slots,
                |dst, _, _| dst[0] = 46,
                timeout_local_bridge(&curve, workers, |a, n| {
                    seen.push((a, n));
                    [seen.len() as u8; 72]
                }),
            )
            .unwrap();
            let mut count = 0;
            let reached = leaves
                .iter()
                .position(|(_, n)| {
                    count += n;
                    count > fail
                })
                .map_or(leaves.len(), |i| i + 1);
            assert_eq!(seen, &leaves[..reached]);
            assert_eq!(curve.calls.get(), (fail + 1).min(7));
            let mut expected = if fail == 7 {
                [99; 72]
            } else {
                [reached as u8; 72]
            };
            expected[0] = if fail == 7 { 46 } else { 9 };
            assert_eq!(out, expected);
        }
    }
}

#[test]
fn migrated_inline_child() {
    use node115_certificate_caller::{TimeoutChild::*, timeout_scheduled_bridge};
    let (provider, ctx, mut tc, mut slots) = fixture();
    slots.rotate_left(2);
    tc[120..128].fill(0);
    // Seven contiguous rows, two workers. Direct 3 splits into 1+2.
    // The queued 4 refreshes its budget, splitting both pairs again.
    for (choice, order, leaves) in [
        (
            StolenLeftFirst,
            [0, 1, 2, 3, 4, 5, 6],
            [
                (4096, 1),
                (4200, 2),
                (4408, 1),
                (4512, 1),
                (4616, 1),
                (4720, 1),
            ],
        ),
        (
            StolenRightFirst,
            [3, 4, 5, 6, 0, 1, 2],
            [
                (4408, 1),
                (4512, 1),
                (4616, 1),
                (4720, 1),
                (4096, 1),
                (4200, 2),
            ],
        ),
    ] {
        for fail in 0..=7 {
            let curve = Curve {
                calls: Cell::new(0),
                fail,
                order,
            };
            let mut out = [99; 72];
            let mut seen = Vec::new();
            replay_timeout_ring_join(
                &mut out,
                &tc,
                0,
                &ctx,
                &provider,
                [0; 72],
                &slots,
                |dst, _, _| dst[0] = 46,
                timeout_scheduled_bridge(
                    &curve,
                    2,
                    |a, n| {
                        if (a, n) == (4408, 4) {
                            choice
                        } else {
                            Reclaimed
                        }
                    },
                    |a, n| {
                        seen.push((a, n));
                        [seen.len() as u8; 72]
                    },
                ),
            )
            .unwrap();
            let calls = (fail + 1).min(7);
            let reached = if choice == StolenLeftFirst {
                [1, 2, 2, 3, 4, 5, 6, 6][fail]
            } else {
                [1, 2, 3, 4, 5, 6, 6, 6][fail]
            };
            assert_eq!(seen, &leaves[..reached]);
            assert_eq!(curve.calls.get(), calls);
            let mut expected = if fail == 7 {
                [99; 72]
            } else {
                [reached as u8; 72]
            };
            expected[0] = if fail == 7 { 46 } else { 9 };
            assert_eq!(out, expected);
        }
    }
}

#[test]
fn steal_after_budget_exhaustion() {
    use node115_certificate_caller::{TimeoutChild::*, timeout_scheduled_bridge};
    let (provider, ctx, mut tc, mut slots) = fixture();
    slots.rotate_left(2);
    tc[120..128].fill(0);
    let curve = Curve {
        calls: Cell::new(0),
        fail: 7,
        order: [3, 4, 5, 6, 1, 2, 0],
    };
    let mut seen = Vec::new();
    let mut out = [99; 72];
    replay_timeout_ring_join(
        &mut out,
        &tc,
        0,
        &ctx,
        &provider,
        [0; 72],
        &slots,
        |dst, _, _| dst[0] = 46,
        timeout_scheduled_bridge(
            &curve,
            2,
            |a, n| match (a, n) {
                (4408, 4) | (4200, 2) => StolenRightFirst,
                _ => Reclaimed,
            },
            |a, n| {
                seen.push((a, n));
                [0; 72]
            },
        ),
    )
    .unwrap();
    assert_eq!(
        seen,
        [
            (4408, 1),
            (4512, 1),
            (4616, 1),
            (4720, 1),
            (4200, 1),
            (4304, 1),
            (4096, 1)
        ]
    );
    assert_eq!(curve.calls.get(), 7);
    assert_eq!(out[0], 46);
}

#[test]
fn stolen_outer_ring() {
    use node115_certificate_caller::{TimeoutChild::*, replay_timeout_scheduled_ring};
    let (provider, ctx, mut tc, mut slots) = fixture();
    slots.rotate_right(3);
    tc[120..128].copy_from_slice(&5u64.to_le_bytes());
    // Two rows at the end and five at the base. The outer stolen job
    // enters with DL=0. Its last two rows share one leaf on two workers.
    for (outer, order, leaves, reached) in [
        (
            StolenRightFirst,
            [2, 3, 4, 5, 6, 0, 1],
            [
                (4096, 1),
                (4200, 1),
                (4304, 1),
                (4408, 2),
                (4616, 1),
                (4720, 1),
            ],
            [1, 2, 3, 4, 4, 5, 6, 6],
        ),
        (
            StolenLeftFirst,
            [0, 1, 2, 3, 4, 5, 6],
            [
                (4616, 1),
                (4720, 1),
                (4096, 1),
                (4200, 1),
                (4304, 1),
                (4408, 2),
            ],
            [1, 2, 3, 4, 5, 6, 6, 6],
        ),
    ] {
        for fail in 0..=7 {
            let curve = Curve {
                calls: Cell::new(0),
                fail,
                order,
            };
            let mut seen = Vec::new();
            let mut out = [88; 72];
            replay_timeout_scheduled_ring(
                &mut out,
                &tc,
                0,
                &ctx,
                &provider,
                [0; 72],
                &slots,
                |dst, _, _| dst[0] = 46,
                outer,
                &curve,
                2,
                |_, _| Reclaimed,
                |a, n| {
                    seen.push((a, n));
                    [seen.len() as u8; 72]
                },
            )
            .unwrap();
            assert_eq!(seen, &leaves[..reached[fail]]);
            assert_eq!(curve.calls.get(), (fail + 1).min(7));
            let mut expected = if fail == 7 {
                [88; 72]
            } else {
                [reached[fail] as u8; 72]
            };
            expected[0] = if fail == 7 { 46 } else { 9 };
            assert_eq!(out, expected);
        }
    }
}
