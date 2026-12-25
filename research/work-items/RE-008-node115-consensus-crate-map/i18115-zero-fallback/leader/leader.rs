use node115_consensus::{
    proposer::ProposerScheduleHistory,
    round_progression::{
        Address, BuiltTimeoutCertificate, ProposerProvider, RoundState, advance_round,
    },
};
use std::cell::RefCell;

struct Trace(ProposerScheduleHistory, RefCell<Vec<(u64, u8)>>);
impl ProposerProvider for Trace {
    fn proposer_for_round(&self, r: u64) -> Option<Address> {
        let key = self.0.select_for_rounds(r, 0).unwrap();
        assert_eq!(key, [key[0]; 20]);
        self.1.borrow_mut().push((r, key[0]));
        Some(key)
    }
}

// PCMPEQB of 16 bytes AND comparison of zero-extended low dwords.
fn mask(a: Address, b: Address) -> u16 {
    let mut bits = 0;
    for i in 0..16 {
        if a[i] == b[i] && (i >= 4 || a[16 + i] == b[16 + i]) {
            bits |= 1 << i;
        }
    }
    bits
}

fn main() {
    let trace = Trace(
        ProposerScheduleHistory {
            jailed_snapshots: vec![(0, vec![])],
            stake_snapshots: vec![(0, vec![([1; 20], 1), ([2; 20], 2000), ([3; 20], 1021)])],
            extra_members: vec![[1; 20], [3; 20]],
            ..Default::default()
        },
        RefCell::default(),
    );
    let cases: &[(u64, u64, bool, &[(u64, u8)])] = &[
        (400, 399, true, &[]),
        (399, 399, false, &[(400, 3)]),
        (400, 400, false, &[(401, 1)]),
        (400, 400, true, &[(400, 3), (401, 1), (401, 1)]),
        (399, 400, true, &[(399, 2), (400, 3), (401, 1)]),
        (400, 401, true, &[(400, 3), (401, 1), (402, 3)]),
        (401, 401, true, &[(401, 1), (402, 3), (402, 3)]),
        (6430, 6430, false, &[(6431, 1)]),
    ];
    let mut changed = 0;
    for &(cur, cert, tc, want) in cases {
        let mut resets = 0;
        for index in 0..23 {
            let mut local = [1; 20];
            if index < 20 {
                local[index] ^= 1;
            } else {
                local.fill((index - 19) as u8);
            }
            let bits = mask([1; 20], local);
            if index < 20 {
                assert_eq!(bits, 0xffff ^ (1 << (index % 16)));
            }
            let mut state = RoundState::<u64>::new(local, cur);
            let opt = tc.then_some(BuiltTimeoutCertificate {
                round: cert,
                high_qc_round: 0,
                high_qc: 0,
                signers: vec![],
            });
            let report = advance_round(&mut state, cert, opt, &trace);
            assert_eq!(trace.1.take(), want);
            assert_eq!(state.round, cur.max(cert + 1));
            let reset = want
                .last()
                .is_some_and(|&(_, k)| mask([k; 20], local) == 0xffff);
            assert_eq!(report.leader_timer_reset, reset);
            assert_eq!(state.leader_timer_enabled, reset);
            resets += usize::from(reset);
            let filtered = want
                .last()
                .is_some_and(|&(_, k)| local == [if k == 1 { 3 } else { k }; 20]);
            changed += usize::from(filtered != reset);
        }
        println!("cur={cur} cert={cert} tc={tc} calls={want:?} resets={resets}/23");
    }
    assert_eq!(changed, 8);
    println!("cases=184 single_byte_positions=20 early_filter_reset_differences={changed}");
}
