use node115_certificate_caller::{NestedScratch, SignedGates, replay_rules, replay_signed};
use node115_nested_certificate_decision::{
    Context, StakeSetProvider,
    sigmap::SigMap,
    signer::{SignaturePrimitives, VoteFrame},
    stake::{StakeMap, StakeSet},
};
use std::cell::RefCell;
fn put(b: &mut [u8], i: usize, x: u64) {
    b[i..i + 8].copy_from_slice(&x.to_le_bytes())
}
struct Trial {
    map: StakeMap,
    case: u8,
    hashes: Vec<[u8; 32]>,
    events: RefCell<String>,
}
impl StakeSetProvider for Trial {
    fn stake_set(&self, _: &Context, _: u64) -> Option<&StakeSet> {
        panic!()
    }
}
impl SignaturePrimitives for Trial {
    fn digest(&self, _: u64, _: &VoteFrame) -> [u8; 32] {
        panic!()
    }
    fn recover(&self, _: &[u8; 65], _: &[u8; 32]) -> Option<[u8; 20]> {
        panic!()
    }
}
impl SignedGates for Trial {
    type RecoveryError = ();
    fn stakes(&self, state: u64, r: u64) -> Result<&StakeMap, [u8; 72]> {
        assert_eq!((state, r), (44, if self.case == 8 { 19 } else { 5 }));
        Ok(&self.map)
    }
    fn digest_zero(&self, _: &[u8; 376]) -> [u8; 32] {
        self.events.borrow_mut().push('d');
        [8; 32]
    }
    fn recover(&self, _: &[u8; 65], _: [u8; 32]) -> Result<[u8; 20], ()> {
        Ok([7; 20])
    }
    fn rules(&self, o: &mut [u8; 72], b: &[u8; 376], s: u64) {
        let case = self.case;
        let qc = NestedScratch {
            lookup: [22; 72],
            mismatch: [23; 72],
        }
        .admission(
            |st, h| {
                assert_eq!(st, 44);
                assert_eq!(h.as_ptr(), b[if case < 6 { 32 } else { 168 }..].as_ptr());
                self.events.borrow_mut().push('q');
                let mut ctx = [0; 144];
                put(&mut ctx, 88, 5);
                (ctx, SigMap::empty_ring())
            },
            self,
            self,
            |_, _| panic!(),
        );
        replay_rules(
            o,
            b,
            s,
            |state, r, k| {
                self.events.borrow_mut().push('p');
                assert_eq!(
                    (state, r, k),
                    (
                        44,
                        match case {
                            0 => u64::MAX,
                            1..=4 => 6,
                            5 => 5,
                            _ => 10,
                        },
                        if case == 8 { 19 } else { 5 }
                    )
                );
                let mut x = [33; 72];
                x[0] = if case == 1 { 40 } else { 46 };
                x[1..21].fill(7);
                if case == 2 {
                    x[20] = 9
                }
                x
            },
            |expected| {
                assert_eq!(expected[19], 9);
                self.digest_zero(b);
            },
            &self.hashes,
            |tmp, tc, state| {
                assert_eq!(tc.as_ptr(), b[24..].as_ptr());
                assert_eq!(state, 44);
                self.events.borrow_mut().push('t');
                tmp[0] = if case == 9 { 8 } else { 46 };
                tmp[55] = 99;
            },
            qc,
        )
    }
}
#[test]
fn signed_rules_full_records() {
    for case in 0..=12 {
        let mut b = [0; 376];
        b[284..304].fill(7);
        let none = (1 << 63) + 1;
        if case < 6 {
            put(&mut b, 24, none)
        } else {
            put(&mut b, 72, 3);
            put(&mut b, 88, 19);
            put(&mut b, 160, 9);
            if case == 8 {
                put(&mut b, 168, none)
            }
        }
        let base = if case < 6 { 32 } else { 168 };
        put(&mut b, base + 40, 5);
        put(
            &mut b,
            base + 48,
            match case {
                0 => u64::MAX,
                5 | 10 => 4,
                6 => 3,
                7 => 9,
                _ => 5,
            },
        );
        put(&mut b, base + 56, if case == 0 { 4 } else { 5 });
        put(&mut b, base + 64, 5);
        let hashes = match case {
            4 => vec![[1; 32], [2; 32], [2; 32], [1; 32]],
            9 | 10 => vec![[4; 32], [6; 32]],
            12 => (0..100)
                .map(|i| {
                    let mut a = [0; 32];
                    a[31] = i;
                    a
                })
                .collect(),
            _ => vec![],
        };
        put(
            &mut b,
            16,
            match case {
                1 | 2 => u64::MAX,
                3 => 101,
                _ => hashes.len() as u64,
            },
        );
        let g = Trial {
            case,
            map: StakeMap::tree([([7; 20], 1)]),
            hashes,
            events: RefCell::default(),
        };
        let mut out = [77; 72];
        replay_signed(&mut out, &b, 44, &g);
        let mut want = [77; 72];
        let (tag, events) = match case {
            0 => {
                for (i, x) in [(8, u64::MAX), (16, 4), (24, 5)] {
                    put(&mut want, i, x)
                }
                (45, "dpq")
            }
            1 => {
                want.fill(33);
                want[1..21].fill(7);
                (40, "dp")
            }
            2 => {
                want[1..40].fill(7);
                want[40] = 9;
                (13, "dpd")
            }
            3 => {
                put(&mut want, 8, 101);
                (41, "dp")
            }
            4 => {
                want[1..33].fill(2);
                (42, "dp")
            }
            5 => (5, "dpq"),
            6 | 7 => {
                put(&mut want, 8, if case == 6 { 3 } else { 9 });
                (12, "dp")
            }
            8 => (46, "dpt"),
            9 | 10 => {
                want.fill(33);
                want[..32].fill(6);
                want[55] = 99;
                if case == 9 { (8, "dpt") } else { (5, "dptq") }
            }
            _ => (46, "dptq"),
        };
        want[0] = tag;
        assert_eq!(out, want, "case {case}");
        assert_eq!(g.events.into_inner(), events);
    }
}
