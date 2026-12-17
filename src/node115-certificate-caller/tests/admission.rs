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
