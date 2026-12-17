use node115_certificate_caller::replay_caller;
use std::cell::RefCell;

const OK: [u8; 72] = [0x2e; 72];
const ABSENT: [u8; 8] = 0x8000_0000_0000_0001u64.to_le_bytes();

#[test]
fn propagated_records_overwrite_all_bytes_and_short_circuit() {
    let block = [0; 0x1e0];
    for gate in 0..2 {
        for tag in (0..=255).filter(|&t| t != 0x2e) {
            let mut out = [0xa5; 72];
            let mut record = std::array::from_fn(|i| i as u8);
            record[0] = tag;
            replay_caller(
                &mut out,
                &block,
                [0; 32],
                0,
                |b| {
                    assert_eq!(b.as_ptr(), block.as_ptr());
                    if gate == 0 { record } else { OK }
                },
                |n| {
                    assert_eq!(gate, 1);
                    assert_eq!(n.as_ptr(), block[0x178..].as_ptr());
                    record
                },
                |_| panic!(),
                3,
                || panic!(),
            );
            assert_eq!(out, record);
        }
    }
}

#[test]
fn two_digest_calls_surround_conditional_slow_path() {
    for state in [0, 1, 2, 3, 4, u32::MAX] {
        for byte in 0..32 {
            let mut block = [0; 0x1e0];
            block[0x1c0 + byte] = 1;
            let mut out = [0xcc; 72];
            let events = RefCell::new(String::new());
            replay_caller(
                &mut out,
                &block,
                [0; 32],
                7,
                |_| OK,
                |_| OK,
                |b| {
                    assert_eq!(b.as_ptr(), block.as_ptr());
                    let mut e = events.borrow_mut();
                    e.push('D');
                    if e.len() == 1 {
                        [0; 32]
                    } else {
                        b[0x1c0..].try_into().unwrap()
                    }
                },
                state,
                || events.borrow_mut().push('S'),
            );
            assert_eq!(events.into_inner(), if state == 0 { "DD" } else { "DSD" });
            assert_eq!(out[0], 0x1e);
            assert_eq!(&out[1..], &[0xcc; 71]);
        }
    }
}

#[test]
fn parent_selection_round_saturation_and_local_writes() {
    for (parent, round) in [(0x20, 0x50), (0x18, 0xa0), (0xa8, 0xa0)] {
        let mut b = [0; 0x1e0];
        if parent == 0x20 {
            b[0x18..0x20].copy_from_slice(&ABSENT);
        }
        if parent == 0x18 {
            b[0xa8..0xb0].copy_from_slice(&ABSENT);
        }
        b[parent + 0x48..parent + 0x68].fill(9);
        b[round..round + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        for (caller, tag) in [
            (0, 0x1f),
            (u64::MAX - 2, 0x1f),
            (u64::MAX - 1, 0x2e),
            (u64::MAX, 0x2e),
        ] {
            let mut out = [0x55; 72];
            let mut calls = 0;
            replay_caller(
                &mut out,
                &b,
                [9; 32],
                caller,
                |_| OK,
                |_| OK,
                |_| {
                    calls += 1;
                    [0; 32]
                },
                3,
                || panic!(),
            );
            assert_eq!(calls, 1);
            assert_eq!(out[0], tag);
            assert_eq!(&out[1..], &[0x55; 71]);
        }
        for i in 0..32 {
            let mut wrong = [9; 32];
            wrong[i] ^= 1;
            let mut out = [0x55; 72];
            replay_caller(
                &mut out,
                &b,
                wrong,
                0,
                |_| OK,
                |_| OK,
                |_| panic!(),
                3,
                || panic!(),
            );
            assert_eq!(out[0], 0x1d);
            assert_eq!(&out[1..], &[0x55; 71]);
        }
    }
}
