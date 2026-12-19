use vaults::deposit::DepositorRecord;
use vaults::withdraw::{GateDateTime, WithdrawDepositor};

fn stamp(day: u32, seconds: u32, nanos: u32) -> [u8; 12] {
    let mut bytes = [0; 12];
    for (dst, word) in bytes.chunks_exact_mut(4).zip([day, seconds, nanos]) {
        dst.copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

#[test]
fn withdraw_depositor_from_deposit_handles_nanos_ge_two_seconds_without_truncation_or_panic() {
    const JAN_1: u32 = 0x00f6_401a;
    const EPOCH: i32 = 719_163;

    let rec = DepositorRecord {
        weight: 0.25,
        deposited_u64: 25_000_000,
        net_i64: 25_000_000,
        mid: stamp(JAN_1, 0, 0),
        timestamp_aux: stamp(JAN_1, 59, 2_500_000_000),
    };

    // Previously panicked on `nanos + delta as u32` in debug (wrapped in release).
    assert_eq!(
        WithdrawDepositor::from_deposit(&rec, 3.0).unlock_time,
        GateDateTime {
            date_days: EPOCH,
            seconds: 63,
            nanos: 500_000_000,
        }
    );

    // Previously truncated `86_400_000_000_000u64 as u32` and dropped the 24h lockup silently.
    assert_eq!(
        WithdrawDepositor::from_deposit(&rec, 86_400.0).unlock_time,
        GateDateTime {
            date_days: EPOCH + 1,
            seconds: 60,
            nanos: 500_000_000,
        }
    );
}
