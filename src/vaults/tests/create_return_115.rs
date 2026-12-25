use std::panic::{catch_unwind, AssertUnwindSafe};
use vaults::deposit::MoveOutcome;
use vaults::lifecycle::{finish_initial_move, CreateCleanup};

#[test]
fn rejection_forwards_inactive_payload_and_preserves_output_gaps() {
    let candidate = [0x77; 184];
    let mut result = std::array::from_fn(|i| i as u8);
    let mut output = [0xee; 192];
    let rejection = MoveOutcome::Rejected { reason: 0x2d };
    assert!(rejection.write_result_prefix((&mut result[..36]).try_into().unwrap()));
    let mut called = false;
    finish_initial_move(&candidate, &result, &mut output, |input| {
        assert_eq!(input, CreateCleanup::Candidate(&candidate));
        called = true;
    });
    assert!(called);
    assert_eq!(&output[..8], &1u64.to_le_bytes());
    assert_eq!(&output[8..16], &[0xee; 8]);
    assert_eq!(&output[16..18], &[0x2d, 0]);
    assert!(output[18..128].iter().copied().eq(18..128));
    assert_eq!(&output[128..], &[0xee; 64]);
}

#[test]
fn every_single_bit_difference_stages_the_whole_move_before_commit() {
    let candidate = std::array::from_fn(|i| 255 - i as u8);
    for bit in 0..64 {
        let mut result = std::array::from_fn(|i| i as u8);
        result[..8].copy_from_slice(&(0x8000_0000_0000_0019u64 ^ (1 << bit)).to_le_bytes());
        let mut output = [0xee; 192];
        let mut called = false;
        finish_initial_move(&candidate, &result, &mut output, |input| {
            assert_eq!(input, CreateCleanup::Move(&result));
            called = true;
        });
        assert!(called);
        assert_eq!(&output[..8], &[0; 8]);
        assert_eq!(&output[8..], &candidate);
    }
}

#[test]
fn helper_boundary_sees_only_rejection_committed() {
    for rejected in [true, false] {
        let mut result = [0x55; 176];
        if rejected {
            result[..8].copy_from_slice(&0x8000_0000_0000_0019u64.to_le_bytes());
        }
        let mut output = [0xee; 192];
        let mut expected = output;
        if rejected {
            expected[..8].copy_from_slice(&1u64.to_le_bytes());
            expected[16..128].fill(0x55);
        }
        assert!(catch_unwind(AssertUnwindSafe(|| {
            finish_initial_move(&[0; 184], &result, &mut output, |_| panic!("stop"));
        }))
        .is_err());
        assert_eq!(output, expected);
    }
}

#[test]
fn post_validation_rows_check_both_cleanup_columns() {
    let mut counts = [0; 2];
    for row in include_str!("vault_new_115.tsv").lines().skip(1) {
        let f: Vec<_> = row.split('\t').collect();
        if f[16] == "0" && f[17] == "0" {
            continue;
        }
        let mut result = [0xaa; 176];
        let outcome = if f[7] == "1" {
            MoveOutcome::Accepted {
                amount_usd: f[0].parse::<f64>().unwrap() / 1e6,
                vault: [0x34; 20],
                vault_equity_before: 0,
                overflows: vec![],
            }
        } else {
            MoveOutcome::Rejected { reason: 10 }
        };
        assert!(outcome.write_result_prefix((&mut result[..36]).try_into().unwrap()));
        let mut output = [0xee; 192];
        let mut calls = [0, 0];
        finish_initial_move(&[0x33; 184], &result, &mut output, |arg| match arg {
            CreateCleanup::Candidate(_) => calls[0] += 1,
            CreateCleanup::Move(_) => calls[1] += 1,
        });
        assert_eq!(
            calls,
            [f[16].parse::<i32>().unwrap(), f[17].parse().unwrap()]
        );
        let status = u64::from_le_bytes(output[..8].try_into().unwrap());
        assert_eq!(status, f[8].parse::<u64>().unwrap());
        if status == 1 {
            assert_eq!(
                format!("{:#x}", u16::from_le_bytes([output[16], output[17]])),
                f[9]
            );
        }
        counts[status as usize] += 1;
    }
    assert!(counts.iter().all(|&n| n > 0));
    println!("success={} rejected={}", counts[0], counts[1]);
}
