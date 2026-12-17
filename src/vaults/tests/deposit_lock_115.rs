//! RE-010 #3925, RE-010-node115-vault-withdrawal/deposit-lock.
use std::collections::BTreeMap;
use vaults::deposit::{vault_move_core, DepositorRecord, MoveOutcome, MoveRequest, MoveState};
use vaults::withdraw::{
    evaluate_withdraw_gate, GateDateTime, WithdrawDepositor, WithdrawGateOutcome,
    WithdrawGateRequest, ERR_LOCKUP_NOT_EXPIRED,
};

fn clock(date_days: i32, seconds: u32, nanos: u32) -> GateDateTime {
    GateDateTime {
        date_days,
        seconds,
        nanos,
    }
}

fn stamp(day: u32, seconds: u32, nanos: u32) -> [u8; 12] {
    let mut bytes = [0; 12];
    for (dst, word) in bytes.chunks_exact_mut(4).zip([day, seconds, nanos]) {
        dst.copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

// 0x44aceec supplies the packed epoch day. The gate tests use CE day counts.
const JAN_1: u32 = 0xf6401a;
const EPOCH: i32 = 719_163;

fn row() -> DepositorRecord {
    DepositorRecord {
        weight: 0.25,
        deposited_u64: 25_000_000,
        net_i64: 25_000_000,
        mid: stamp(JAN_1, 0, 0),
        timestamp_aux: stamp(JAN_1, 100, 3),
    }
}

#[test]
fn accepted_top_up_relocks_the_whole_position_but_a_rejection_does_not() {
    assert_eq!(
        vaults::TARGET_SHA256,
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    );
    let user = [1; 20];
    let mut state = MoveState {
        global_balance: 0,
        entries: BTreeMap::from([
            (user, row()),
            (
                [2; 20],
                DepositorRecord {
                    weight: 0.75,
                    deposited_u64: 75_000_000,
                    net_i64: 75_000_000,
                    ..row()
                },
            ),
        ]),
    };
    let mut top_up = MoveRequest {
        depositor: user,
        leader: [2; 20],
        vault: [3; 20],
        raw_mode: 0,
        policy_byte: 1,
        bypass_leader_check: false,
        amount: 5_000_000,
        depositor_available: 4_999_999,
        child_vaults: vec![],
        timestamp_aux: stamp(JAN_1, 86_390, 17),
    };
    let run = |req: &MoveRequest, state: &mut MoveState| {
        vault_move_core(
            req,
            state,
            |_| 100_000_000,
            |state, key, _, _, _| {
                state.entries.get_mut(&key).unwrap().weight = 30.0 / 105.0;
                state.entries.get_mut(&req.leader).unwrap().weight = 75.0 / 105.0;
            },
        )
    };
    assert_eq!(
        run(&top_up, &mut state),
        MoveOutcome::Rejected { reason: 0x2d }
    );
    let read = |state: &MoveState| WithdrawDepositor::from_deposit(&state.entries[&user], 20.0);
    assert_eq!(read(&state).unlock_time, clock(EPOCH, 120, 3));
    top_up.depositor_available += 1;
    assert!(matches!(
        run(&top_up, &mut state),
        MoveOutcome::Accepted { .. }
    ));
    let position = read(&state);
    assert_eq!(position.share_fraction, 30.0 / 105.0);
    assert_eq!(position.unlock_time, clock(EPOCH + 1, 10, 17));

    let entries = BTreeMap::from([(user, position)]);
    let mut req = WithdrawGateRequest {
        vault_tag: 0,
        vault_leader_key: top_up.vault,
        self_leader_key: top_up.leader,
        depositor: user,
        child_vaults: vec![],
        request_time: clock(EPOCH + 1, 10, 16),
        mode: 1,
        requested_amount: 10_000_000,
        available_amount: 30_000_000,
        enforce_min_remaining: false,
        min_remaining_vault: 0,
        locked_amount: 0,
        kind_flag: false,
    };
    let check = |req: &WithdrawGateRequest| evaluate_withdraw_gate(req, &entries, |_| 105_000_000);
    assert_eq!(
        check(&req),
        WithdrawGateOutcome::Rejected {
            code: ERR_LOCKUP_NOT_EXPIRED
        }
    );
    req.vault_tag = 1;
    assert!(matches!(check(&req), WithdrawGateOutcome::Admitted { .. }));
    req.vault_tag = 0;
    req.request_time.nanos += 1;
    assert!(matches!(check(&req), WithdrawGateOutcome::Admitted { .. }));
}

#[test]
fn lock_duration_rounding_and_both_saturation_steps() {
    let deadline = |timestamp_aux, seconds| {
        WithdrawDepositor::from_deposit(
            &DepositorRecord {
                timestamp_aux,
                ..row()
            },
            seconds,
        )
        .unlock_time
    };
    let start = stamp(JAN_1, 0, 0);
    assert_eq!(deadline(start, 86_400.0), clock(EPOCH + 1, 0, 0));
    // Exact binary half-nanosecond ties, rounded to even at 0x15edac4..0x15edad6.
    assert_eq!(deadline(start, 1.0 / 1024.0), clock(EPOCH, 0, 976_562));
    assert_eq!(deadline(start, 3.0 / 1024.0), clock(EPOCH, 0, 2_929_688));
    for seconds in [-1.0, f64::INFINITY, f64::NAN, f64::MAX] {
        assert_eq!(deadline(start, seconds), clock(EPOCH, 0, 0));
    }
    for seconds in [1e10, 1e20] {
        assert_eq!(
            deadline(start, seconds),
            clock(EPOCH + 106_751, 85_636, 854_775_807)
        );
    }
    // At 0x162a9c9 a leap second persists only while the sum stays below 2e9.
    let leap = stamp(JAN_1, 59, 1_500_000_000);
    assert_eq!(deadline(leap, 0.25), clock(EPOCH, 59, 1_750_000_000));
    assert_eq!(deadline(leap, 0.5), clock(EPOCH, 60, 0));
    // 0x4679d0 is used on date overflow, even when the time would wrap to midnight.
    let last = stamp(0x7fffd6de, 86_399, 999_999_999);
    assert_eq!(deadline(last, 1e-9), clock(95_745_399, 86_399, 999_999_999));
}
