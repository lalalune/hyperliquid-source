use exchange::bole_reserve::{Accrual, ReserveRecord, BOLE_SCALE};

const JAN_1: u32 = (2025 << 13) | (1 << 4) | 3;
const START: [u32; 3] = [JAN_1, 0, 111];

fn record(time: [u32; 3], fields: &[(usize, u64)]) -> ReserveRecord {
    let mut bytes = [0u8; 0xb0];
    bytes[0..16].fill(0xa5);
    bytes[0xac..].fill(0x5a);
    for (out, value) in bytes[0xa0..0xac].chunks_exact_mut(4).zip(time) {
        out.copy_from_slice(&value.to_le_bytes());
    }
    for &(at, value) in fields {
        bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    ReserveRecord(bytes)
}

#[test]
fn exact_word_equality_bypasses_math_but_same_millisecond_does_not() {
    // Borrow conversion overflows. Only exact equality reaches the sweep.
    let mut r = record(
        START,
        &[(0x18, 3), (0x28, 7), (0x40, u64::MAX), (0x58, u64::MAX)],
    );
    let before = r.clone();
    for now in [[JAN_1, 0, 112], [JAN_1 ^ 1, 0, 111]] {
        assert_eq!(r.accrue_interest(now, 0), Accrual::default());
        assert_eq!(r, before);
    }
    assert_eq!(r.accrue_interest(START, 0), Accrual::default());
    assert_eq!(
        r,
        record(
            START,
            &[(0x20, 3), (0x28, 4), (0x40, u64::MAX), (0x58, u64::MAX)]
        )
    );
}

#[test]
fn different_raw_clock_with_zero_elapsed_time_still_stamps() {
    let mut r = record(START, &[(0x18, 7), (0x28, 1)]);
    let now = [JAN_1, 0, 999_999];
    assert!(r.accrue_interest(now, 0).indices_updated);
    assert_eq!(r, record(now, &[(0x18, 6), (0x20, 1)]));
    let mut before_epoch = record([(1969 << 13) | (365 << 4), 86_399, 999_999_999], &[]);
    assert_eq!(before_epoch.state().last_accrual_ms, 0);
    assert!(
        before_epoch
            .accrue_interest([(1970 << 13) | 16, 0, 0], 0)
            .indices_updated
    );
}

#[test]
fn exactly_a_julian_year_updates_both_indices_and_reports_both_saturations() {
    let mut r = record(
        START,
        &[
            (0x18, 17),
            (0x20, u64::MAX - 1),
            (0x28, u64::MAX),
            (0x40, 100),
            (0x58, BOLE_SCALE),
            (0x60, 100),
            (0x78, BOLE_SCALE),
            (0x90, BOLE_SCALE),
            (0x98, BOLE_SCALE),
        ],
    );
    let before = r.clone();
    let date = (2026 << 13) | 16;
    for now in [[date, 21_600, 1_000_000], [(2024 << 13) | 16, 0, 0]] {
        assert_eq!(r.accrue_interest(now, BOLE_SCALE / 2), Accrual::default());
        assert_eq!(r, before);
    }
    let now = [date, 21_600, 777];
    assert_eq!(
        r.accrue_interest(now, BOLE_SCALE / 2),
        Accrual {
            indices_updated: true,
            pending_overflow: true,
            paid_overflow: true,
        }
    );
    assert_eq!(
        r,
        record(
            now,
            &[
                (0x20, u64::MAX),
                (0x28, u64::MAX - 17),
                (0x40, 100),
                (0x58, 2 * BOLE_SCALE),
                (0x60, 100),
                (0x78, 3 * BOLE_SCALE / 2),
                (0x90, BOLE_SCALE),
                (0x98, BOLE_SCALE),
            ]
        )
    );
}

#[test]
fn equity_reports_each_saturation_and_stops_on_error() {
    use exchange::bole_reserve::BoleMathError::{Insolvency, Overflow};
    let max = u64::MAX;
    for (cash, pending, borrow, supply, index, expected, reports) in [
        // Both sides saturate to MAX, so surplus is zero. Adding the fees also overflows.
        (max, max, 1, 1, BOLE_SCALE, Ok(max), 3),
        // A positive surplus overflows the already saturated fee balance.
        (max, 1, 1, 1, BOLE_SCALE, Ok(max), 3),
        // Saturating the liability is observable even on insolvency.
        (0, max, 1, 1, BOLE_SCALE, Err(Insolvency), 1),
        (0, 1, 0, 1, BOLE_SCALE, Err(Insolvency), 0),
        (max, max, max, 1, max, Err(Overflow), 0),
        (1, 0, 0, 1, BOLE_SCALE, Ok(max), 0),
    ] {
        let reserve = record(
            START,
            &[
                (0x18, cash),
                (0x20, max),
                (0x28, pending),
                (0x40, borrow),
                (0x58, index),
                (0x60, supply),
                (0x78, BOLE_SCALE),
            ],
        )
        .state();
        let mut calls = 0;
        assert_eq!(reserve.protocol_equity_with_report(|| calls += 1), expected);
        assert_eq!(calls, reports);
        assert_eq!(reserve.protocol_equity_and_solvency_check(), expected);
    }
}

#[test]
fn rate_readers_select_the_segment_endpoint_on_error() {
    // The scale is 10^14. A rate unit here is one basis point.
    let unit = 10_000_000_000;
    let kink = BOLE_SCALE / 2;
    for (borrow, index, base, mid, high, expected) in [
        (0, BOLE_SCALE, 10, 30, 50, 10),
        (1, BOLE_SCALE, 10, 30, 50, 20),
        (2, BOLE_SCALE, 10, 30, 50, 30),
        (3, BOLE_SCALE, 10, 30, 50, 40),
        (1, BOLE_SCALE, 40, 30, 50, 30),
        (3, BOLE_SCALE, 10, 30, 20, 20),
        (u64::MAX, u64::MAX, 10, 30, 50, 10),
    ] {
        let r = record(
            [0; 3],
            &[
                (0x40, borrow),
                (0x58, index),
                (0x60, 4),
                (0x78, BOLE_SCALE),
                (0x80, base * unit),
                (0x88, high * unit),
                (0x90, mid * unit),
                (0x98, kink),
            ],
        );
        assert_eq!(r.yearly_borrow_rate_bps(), expected);
        let rate = (expected * unit) as f64 / BOLE_SCALE as f64;
        assert_eq!(r.yearly_borrow_rate_f64().to_bits(), rate.to_bits());
    }
}

#[test]
fn outflow_caps_keep_cash_and_utilization_inputs_separate() {
    let scale = BOLE_SCALE;
    let cash = record(START, &[(0x18, 88)]);
    let reserve = record(
        START,
        &[(0x40, 10), (0x58, scale), (0x60, 100), (0x78, scale)],
    );
    assert_eq!(cash.cap_outflow_wei(120, true, None), Ok(88));
    assert_eq!(
        cash.cap_outflow_wei(120, true, Some((&reserve, scale * 9 / 10))),
        Ok(80)
    );
    assert_eq!(
        cash.cap_outflow_wei(120, true, Some((&reserve, scale * 95 / 100))),
        Ok(85)
    );
    assert_eq!(
        cash.cap_outflow_wei(120, false, Some((&reserve, scale))),
        Ok(88)
    );
    assert_eq!(
        cash.cap_outflow_wei(7, false, Some((&reserve, scale))),
        Ok(7)
    );
    assert_eq!(
        reserve.cap_outflow_wei(120, true, Some((&reserve, scale))),
        Ok(0)
    );
}

#[test]
fn zero_cash_does_not_suppress_enabled_errors() {
    use exchange::bole_reserve::BoleMathError::{DivisionByZero, Overflow};
    let empty = record(START, &[]);
    let wide = record(
        START,
        &[
            (0x40, u64::MAX),
            (0x58, u64::MAX),
            (0x60, u64::MAX),
            (0x78, u64::MAX),
        ],
    );
    for borrow in [false, true] {
        assert_eq!(empty.cap_outflow_wei(0, borrow, None), Ok(0));
        assert_eq!(
            empty.cap_outflow_wei(0, borrow, Some((&wide, 0))),
            Err(Overflow)
        );
        assert_eq!(
            empty.cap_outflow_wei(1, borrow, Some((&empty, 0))),
            Err(DivisionByZero)
        );
    }
}

#[test]
fn liquidity_rounds_in_share_space_before_valuing_the_delta() {
    let scale = BOLE_SCALE;
    let reserve = record(
        START,
        &[
            (0x40, 1),
            (0x58, scale * 3 / 2),
            (0x60, 9),
            (0x78, scale * 3 / 2),
        ],
    );
    // Floor 13 supplied to 6 allowed at 50%, then 4 shares minus 1.
    assert_eq!(
        reserve.max_delta_wei_for_target_utilization(true, scale / 2),
        Ok(4)
    );
    // Ceil borrowed to 2, require 4 supplied or 3 shares, release 6.
    assert_eq!(
        reserve.max_delta_wei_for_target_utilization(false, scale / 2),
        Ok(9)
    );
    assert_eq!(
        reserve.max_delta_wei_for_target_utilization(true, scale * 2),
        Ok(24)
    );
    assert_eq!(reserve.max_delta_wei_for_target_utilization(true, 0), Ok(0));
}
