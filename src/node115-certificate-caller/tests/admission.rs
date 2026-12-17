use node115_certificate_caller::{AttachmentList, OwnerSnapshot, RetainedRow, SignedGates};
use node115_nested_certificate_decision::stake::StakeMap;
use std::cell::RefCell;

const STATE: u64 = 0x8877665544332211;
struct Gates {
    map: StakeMap,
    trace: RefCell<String>,
    fail: u8,
}
impl SignedGates for Gates {
    type RecoveryError = ();
    fn stakes(&self, state: u64, round: u64) -> Result<&StakeMap, [u8; 72]> {
        assert_eq!(state, STATE);
        self.trace.borrow_mut().push(match round {
            71 => 'P',
            72 => 'C',
            _ => panic!("wrong round"),
        });
        if round == 72 && self.fail == 2 {
            Err([40; 72])
        } else {
            Ok(&self.map)
        }
    }
    fn digest_zero(&self, b: &[u8; 376]) -> [u8; 32] {
        let k = b[0x11c];
        self.trace.borrow_mut().push(if k == 1 { 'p' } else { 'c' });
        [k; 32]
    }
    fn recover(&self, s: &[u8; 65], d: [u8; 32]) -> Result<[u8; 20], ()> {
        assert_eq!(*s, [d[0] + 8; 65]);
        self.trace.borrow_mut().push('s');
        if self.fail == d[0] * 2 - 1 {
            Err(())
        } else {
            Ok([d[0]; 20])
        }
    }
    fn rules(&self, o: &mut [u8; 72], b: &[u8; 376], state: u64) {
        assert_eq!(state, STATE);
        self.trace.borrow_mut().push('r');
        o[0] = 46;
        o[71] = b[0x11c];
    }
}
fn put(b: &mut [u8], i: usize, x: u64) {
    b[i..i + 8].copy_from_slice(&x.to_le_bytes())
}

#[test]
fn descriptor_state_shared_scratch_and_owner_transfer() {
    for p in [0x20, 0x18, 0xa8] {
        for c in [0x20, 0x18, 0xa8] {
            for fail in 0..=6 {
                let mut owner = [0; 872];
                let mut desc = [0; 50];
                desc[49] = 1;
                put(&mut desc, 8, STATE);
                for (start, base, k) in [(16, p, 1u8), (392, c, 2)] {
                    let b = &mut owner[start..start + 376];
                    if base != 0xa8 {
                        put(b, if base == 0x20 { 24 } else { 168 }, (1 << 63) + 1);
                    }
                    put(b, base + 64, 70 + u64::from(k));
                    b[284..304].fill(k);
                    b[304..369].fill(k + 8);
                    if k == 2 {
                        put(b, if base == 32 { 80 } else { 160 }, 1);
                        b[base + 72..base + 104].fill(if fail == 5 { 0 } else { 1 });
                    }
                }
                owner[840..].fill(if fail == 6 { 3 } else { 2 });
                let gates = Gates {
                    map: StakeMap::tree([([1; 20], 1), ([2; 20], 1)]),
                    trace: RefCell::default(),
                    fail,
                };
                let row = RetainedRow {
                    owner: &owner,
                    descriptor: &desc,
                };
                let mut out = [0xaa; 72];
                let mut owners = [8, 16].map(|address| OwnerSnapshot {
                    address,
                    strong: 2,
                    weak: 1,
                });
                let mut list = AttachmentList {
                    data: 0,
                    capacity: 0,
                    entries: &[],
                    pool: &mut [],
                };
                list.validate(
                    &mut out,
                    [0xbb; 72],
                    &mut owners,
                    |scratch| {
                        row.replay_admission(
                            scratch,
                            &[],
                            &[],
                            [[0xcc; 72], [0xdd; 72]],
                            &gates,
                            |o, q, state| {
                                assert_eq!(state, STATE);
                                assert_eq!(q.as_ptr(), owner[768..].as_ptr());
                                assert_eq!((o[0], o[71]), (46, 2));
                                gates.trace.borrow_mut().push('n');
                                if fail == 4 {
                                    o[0] = 7;
                                }
                            },
                            3,
                            || gates.trace.borrow_mut().push('w'),
                        )
                    },
                    |_| panic!(),
                )
                .unwrap();
                let (tag, fill, trace) = match fail {
                    1 => (1, 0xcc, "Pps"),
                    2 => (40, 40, "PpsrpC"),
                    3 => (1, 0xdd, "PpsrpCcs"),
                    4 => (7, 0xdd, "PpsrpCcsrn"),
                    5 => (29, 0xbb, "PpsrpCcsrn"),
                    6 => (30, 0xbb, "PpsrpCcsrncwc"),
                    _ => (46, 0xaa, "PpsrpCcsrnc"),
                };
                let mut want = [fill; 72];
                want[0] = tag;
                if fail == 4 {
                    want[71] = 2;
                }
                if fail == 0 {
                    put(&mut want, 8, 8);
                    put(&mut want, 16, 16);
                }
                assert_eq!(out, want, "{p} {c} {fail}");
                assert_eq!(gates.trace.into_inner(), trace);
                assert_eq!(owners.map(|o| o.strong), [if fail == 0 { 2 } else { 1 }; 2]);
            }
        }
    }
}

mod nested {
    use super::*;
    use node115_certificate_caller::NestedScratch;
    use node115_nested_certificate_decision::{
        Context, StakeSetProvider,
        sigmap::{SigMap, SigRow},
        signer::{SignaturePrimitives, VoteFrame},
        stake::StakeSet,
    };
    struct Verification {
        set: StakeSet,
        case: u8,
        events: RefCell<String>,
    }
    impl StakeSetProvider for Verification {
        fn stake_set(&self, ctx: &Context, round: u64) -> Option<&StakeSet> {
            assert_eq!(ctx.pair, [17, 5]);
            assert_eq!(round, 6);
            self.events.borrow_mut().push('p');
            (self.case != 4).then_some(&self.set)
        }
    }
    impl SignaturePrimitives for Verification {
        fn digest(&self, v: u64, f: &VoteFrame) -> [u8; 32] {
            self.events.borrow_mut().push('d');
            assert_eq!(v, 1);
            assert_eq!(f.hash, [2; 32]);
            assert_eq!([f.f30, f.f38, f.f40], [9, 8, 6]);
            assert_eq!(f.signer, [3; 20]);
            assert_eq!(f.pair, [if self.case >= 10 { 18 } else { 17 }, 5]);
            [77; 32]
        }
        fn recover(&self, s: &[u8; 65], d: &[u8; 32]) -> Option<[u8; 20]> {
            self.events.borrow_mut().push('r');
            assert_eq!(*s, [33; 65]);
            assert_eq!(*d, [77; 32]);
            (!matches!(self.case, 7 | 10)).then_some([3; 20])
        }
    }
    fn diagnostic(current: [u64; 2], observed: [u64; 2]) -> ! {
        std::panic::panic_any((current, observed))
    }
    #[test]
    fn child_verification_through_retained_row() {
        for tree in [false, true] {
            for case in 0..=11 {
                let mut owner = [0; 872];
                let mut desc = [0; 50];
                desc[49] = 1;
                put(&mut desc, 8, STATE);
                for (start, k) in [(16, 1u8), (392, 2)] {
                    let block = &mut owner[start..start + 376];
                    put(block, 24, (1 << 63) + 1);
                    put(block, 96, 70 + u64::from(k));
                    block[284..304].fill(k);
                    block[304..369].fill(k + 8);
                }
                put(&mut owner, 472, 1);
                owner[496..528].fill(1);
                let qc = &mut owner[768..];
                let first = match case {
                    3 => 16,
                    10 | 11 => 18,
                    _ => 17,
                };
                let round = match case {
                    0 => 4,
                    1 => 5,
                    2 => 8,
                    _ => 9,
                };
                let key = if case == 5 { 4 } else { 3 };
                let row = SigRow {
                    key: [key; 20],
                    sig: [33; 65],
                };
                let sigs = if tree {
                    put(qc, 0, 1 << 63);
                    SigMap::tree([row])
                } else {
                    put(qc, 0, 2);
                    put(qc, 16, 1);
                    SigMap::ring(
                        vec![
                            SigRow {
                                key: [99; 20],
                                sig: [0; 65],
                            },
                            row,
                        ],
                        1,
                        1,
                    )
                    .unwrap()
                };
                put(qc, 8, 0x1234);
                put(qc, 24, 1);
                for (at, value) in [(32, first), (40, 5), (48, round), (56, 8), (64, 6)] {
                    put(qc, at, value);
                }
                qc[72..].fill(2);
                let mut context = [0; 144];
                put(&mut context, 80, 17);
                put(&mut context, 88, 5);
                put(
                    &mut context,
                    136,
                    if case == 8 { 0.5f64.to_bits() } else { 0 },
                );
                let gates = Gates {
                    map: StakeMap::tree([([1; 20], 1), ([2; 20], 1)]),
                    trace: RefCell::default(),
                    fail: 0,
                };
                let verification = Verification {
                    case,
                    events: RefCell::default(),
                    set: StakeSet {
                        stakes: StakeMap::tree([
                            ([3; 20], if case == 6 { 2 } else { 3 }),
                            ([8; 20], 1),
                        ]),
                        validators: [[3; 20], [8; 20]].into(),
                        validator_count: 2,
                    },
                };
                let scratch = NestedScratch {
                    lookup: [0x41; 72],
                    mismatch: [0x42; 72],
                };
                let retained = RetainedRow {
                    owner: &owner,
                    descriptor: &desc,
                };
                let mut out = [0xaa; 72];
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    retained
                        .replay_admission(
                            &mut out,
                            &[],
                            &[],
                            [[0xcc; 72], [0xdd; 72]],
                            &gates,
                            scratch.admission(
                                |state, header| {
                                    assert_eq!(state, STATE);
                                    assert_eq!(header, &owner[768..800]);
                                    verification.events.borrow_mut().push('n');
                                    (context, sigs)
                                },
                                &verification,
                                &verification,
                                diagnostic,
                            ),
                            3,
                            || panic!(),
                        )
                        .unwrap();
                }));
                assert_eq!(
                    &*verification.events.borrow(),
                    match case {
                        0..=3 => "n",
                        4..=6 | 8 => "np",
                        _ => "npdr",
                    }
                );
                assert_eq!(
                    &*gates.trace.borrow(),
                    if case == 9 { "PpsrpCcsrc" } else { "PpsrpCcsr" }
                );
                if case == 11 {
                    assert_eq!(
                        result.unwrap_err().downcast_ref::<([u64; 2], [u64; 2])>(),
                        Some(&([17, 5], [18, 5]))
                    );
                    assert_eq!(out, [0xaa; 72]);
                    continue;
                }
                result.unwrap();
                let mut want = [0xdd; 72];
                want[71] = 2;
                match case {
                    2 => want[8..32].copy_from_slice(&owner[816..840]),
                    3 | 10 => {
                        want.fill(0x42);
                        want[8..24].copy_from_slice(&owner[800..816]);
                        want[24..40].copy_from_slice(&context[80..96]);
                    }
                    4 => {
                        want.fill(0x41);
                        put(&mut want, 8, 6);
                    }
                    5 => {
                        want.fill(0x41);
                        want[1..21].fill(4);
                    }
                    9 => want.fill(0xaa),
                    _ => {}
                }
                want[0] = [5, 6, 45, 0, 40, 44, 7, 2, 7, 46, 0][case as usize];
                assert_eq!(out, want, "case {case} tree {tree}");
            }
        }
    }
}
