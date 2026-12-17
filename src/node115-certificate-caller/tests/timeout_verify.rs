use node115_certificate_caller::{
    NestedScratch, replay_rules, replay_timeout_ring, replay_timeout_tree,
};
use node115_nested_certificate_decision::{
    Context, StakeSetProvider,
    sigmap::SigMap,
    signer::{SignaturePrimitives, VoteFrame},
    stake::{StakeMap, StakeSet},
};
use std::cell::RefCell;

struct Snapshot {
    set: StakeSet,
    case: u8,
    events: RefCell<String>,
}
impl StakeSetProvider for Snapshot {
    fn stake_set(&self, c: &Context, r: u64) -> Option<&StakeSet> {
        self.events.borrow_mut().push('s');
        assert_eq!((c.pair, r), ([17, 5], 5));
        (self.case != 0).then_some(&self.set)
    }
}
impl SignaturePrimitives for Snapshot {
    fn digest(&self, _: u64, _: &VoteFrame) -> [u8; 32] {
        panic!()
    }
    fn recover(&self, _: &[u8; 65], _: &[u8; 32]) -> Option<[u8; 20]> {
        panic!()
    }
}
fn put(b: &mut [u8], i: usize, x: u64) {
    b[i..i + 8].copy_from_slice(&x.to_le_bytes())
}

#[test]
fn timeout_to_rules() {
    for head in [1usize, 3, 7, 0] {
        for case in 0..=10 {
            let mut block = [0; 376];
            put(&mut block, 168, (1 << 63) + 1);
            let qc = &mut block[24..168];
            let high = if case == 7 { 4 } else { 5 };
            for (i, x) in [
                (8, 8),
                (32, 17),
                (40, 5),
                (48, high),
                (56, 5),
                (64, 5),
                (104, 4),
                (112, 4096),
                (120, head as u64),
                (128, if case == 2 { 0 } else { 2 }),
                (136, if case == 4 { 5 } else { 9 }),
            ] {
                put(qc, i, x)
            }
            let mut slots = [[0xee; 104]; 4];
            for n in 0..2 {
                let row = &mut slots[(head + n) % 4];
                row[..20].fill(if case == 1 { 9 - n as u8 } else { 1 + n as u8 });
                put(
                    row,
                    24,
                    match (case, n) {
                        (3, _) => 3,
                        (10, 0) => u64::MAX,
                        (_, 0) => 2,
                        _ => high,
                    },
                );
                row[32..97].fill(50 + n as u8);
            }
            // Head zero selects a separate two-key tree fixture.
            let mut leaf = [0u8; 0x458];
            if head == 0 {
                put(qc, 104, 1 << 63);
                put(qc, 112, 1);
                if case != 2 {
                    leaf[0x456] = 2;
                    for (i, row) in slots[..2].iter().enumerate() {
                        leaf[0x378 + i * 20..][..20].copy_from_slice(&row[..20]);
                        leaf[i * 80..][..73].copy_from_slice(&row[24..97]);
                    }
                }
            }
            let st = Snapshot {
                case,
                events: RefCell::default(),
                set: StakeSet {
                    stakes: StakeMap::tree([
                        ([1; 20], 1),
                        ([2; 20], if case == 5 { 1 } else { 2 }),
                        ([3; 20], 1),
                    ]),
                    validators: [[1; 20], [2; 20], [3; 20]].into(),
                    validator_count: 3,
                },
            };
            let ctx = Context {
                pair: [17, 5],
                quorum_fraction_bits: if case == 6 { 0.7f64.to_bits() } else { 0 },
            };
            let nested = NestedScratch {
                lookup: [33; 72],
                mismatch: [44; 72],
            }
            .admission(
                |state, h| {
                    st.events.borrow_mut().push('q');
                    assert_eq!(state, 89);
                    assert_eq!(h.as_ptr(), block[24..].as_ptr());
                    let mut context = [0; 144];
                    put(&mut context, 80, 17);
                    put(&mut context, 88, 5);
                    put(&mut context, 136, ctx.quorum_fraction_bits);
                    (context, SigMap::empty_ring())
                },
                &st,
                &st,
                |_, _| panic!(),
            );
            let mut out = [77; 72];
            let mut proposer = [55; 72];
            proposer[0] = 46;
            proposer[1..21].fill(0);
            replay_rules(
                &mut out,
                &block,
                89,
                |_, _, _| proposer,
                |_| panic!(),
                &[],
                |o, t, s| {
                    let reduce =
                        |dst: &mut [u8; 72],
                         set: &StakeSet,
                         pair: [u64; 2],
                         r: u64,
                         rows: &[node115_certificate_caller::TimeoutRow]| {
                            st.events.borrow_mut().push('v');
                            assert!(std::ptr::eq(set, &st.set));
                            assert_eq!((pair, r), ([17, 5], 9));
                            assert_eq!(
                                rows.iter()
                                    .map(|x| (x.key, x.value, x.signature))
                                    .collect::<Vec<_>>(),
                                vec![([1; 20], 2, [50; 65]), ([2; 20], 5, [51; 65])]
                            );
                            dst[0] = if case == 8 { 9 } else { 46 };
                        };
                    if head == 0 {
                        replay_timeout_tree(o, t, s, &ctx, &st, [66; 72], &[&leaf], nested, reduce)
                    } else {
                        replay_timeout_ring(o, t, s, &ctx, &st, [66; 72], &slots, nested, reduce)
                    }
                    .unwrap()
                },
                |_, _, _| panic!(),
            );
            let mut expected = proposer;
            let (tag, trace) = match case {
                0 => {
                    expected.fill(66);
                    put(&mut expected, 8, 5);
                    (40, "s")
                }
                1 => {
                    expected.fill(66);
                    expected[1..21].fill(9);
                    (44, "s")
                }
                2 | 5 | 6 => (8, "s"),
                3 | 4 | 10 => (11, "s"),
                7 => {
                    let words = if head == 0 {
                        [5, 1, 0, 2, 1, 0, 1, 0, 0]
                    } else if head == 1 {
                        [5, 4096, 4096, 4408, 4408, 0, 4408, 4096, 3]
                    } else {
                        [5, 4512, 4512, 4200, 4200, 0, 4512, 4096, 1]
                    };
                    for (i, x) in words.into_iter().enumerate() {
                        put(&mut expected, 8 * i, x)
                    }
                    (5, "sq")
                }
                8 => (9, "sqv"),
                _ => {
                    expected.fill(77);
                    (46, "sqv")
                }
            };
            expected[0] = tag;
            assert_eq!(out, expected, "head {head} case {case}");
            assert_eq!(st.events.into_inner(), trace);
        }
    }
}
