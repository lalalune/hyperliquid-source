//! Vault withdrawal admission gate (`0x44ab4a0`).
//!
//! Anchored to node #115 evidence packet `research/work-items/vaults-withdraw-gate-115`.

use std::collections::BTreeMap;

use crate::{
    finite_clamp_i64, sat_add_i64, sat_sub_i64, sat_trunc_i64, Address, TINY_EPS, USD_SCALE,
};

/// Minimum allowed withdrawal fraction ratio (`0x459b00`: `1e-8`).
pub const MIN_WITHDRAW_RATIO: f64 = 1e-8;

/// Dust/excess threshold when leaving remaining equity (`5_000_000` = $5.00 in 1e6).
pub const EXCESS_DUST_THRESHOLD: i64 = 5_000_000;

/// Leader self-withdrawal slack factor (`0x459038`: `0.05` = 5%).
pub const SELF_SLACK_FACTOR: f64 = 0.05;

/// Leader minimum remaining equity in 1e6 units (`100_000_000` = $100.00).
pub const LEADER_MIN_REMAINING_EQUITY: i64 = 100_000_000;

/// Minimum displayed close ratio when `taken > locked` (`0x4592d8`: `0.2` = 20%).
pub const KIND_RATIO_FLOOR: f64 = 0.2;

/// Observed withdrawal rejection tags from `0x44ab4a0`.
pub const ERR_NONPOSITIVE_VAULT_EQUITY: u16 = 0x0A;
pub const ERR_MISSING_DEPOSITOR: u16 = 0x0B;
pub const ERR_LOCKUP_NOT_EXPIRED: u16 = 0x0C;
pub const ERR_EXCEEDS_AVAILABLE: u16 = 0x0D;
pub const ERR_RATIO_OUT_OF_RANGE: u16 = 0x0E;
pub const ERR_LEADER_SLACK_VIOLATION: u16 = 0x0F;
pub const ERR_LEADER_MIN_REMAINING: u16 = 0x10;
pub const ERR_REMAINING_BELOW_DUST: u16 = 0x2A;
pub const ERR_VAULT_BELOW_MIN_REMAINING: u16 = 0x11F;

/// Comparable `(date_days, seconds_of_day, nanos)` timestamp triple observed in `0x44ab4a0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct GateDateTime {
    pub date_days: i32,
    pub seconds: u32,
    pub nanos: u32,
}

/// Depositor entry subset inspected by `0x44ab4a0`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct WithdrawDepositor {
    pub share_fraction: f64,
    pub unlock_time: GateDateTime,
}

impl WithdrawDepositor {
    /// Project a settled position into the withdrawal gate (0x44ab8d3).
    /// Assumes a valid packed chrono timestamp. Compare with a request
    /// expressed in CE days, as in action dispatch. Tag 1 ignores the lock.
    pub fn from_deposit(entry: &crate::deposit::DepositorRecord, lockup_seconds: f64) -> Self {
        let stamp = entry.timestamp_aux;
        let date = i32::from_le_bytes(stamp[..4].try_into().unwrap());
        let seconds = u32::from_le_bytes(stamp[4..8].try_into().unwrap());
        let mut nanos = u32::from_le_bytes(stamp[8..].try_into().unwrap());
        let years = (date >> 13) - 1;
        let days = years * 365 + years.div_euclid(4) - years.div_euclid(100)
            + years.div_euclid(400)
            + ((date >> 4) & 511);

        // 0x15ed96e falls back to rounded microseconds. The caller caps
        // the combined duration at i64::MAX nanoseconds (0x44ab905).
        let delay = std::time::Duration::try_from_secs_f64(lockup_seconds).unwrap_or_else(|_| {
            let micros = (lockup_seconds * 1e6).round();
            std::time::Duration::from_micros(if micros.is_finite() { micros as u64 } else { 0 })
        });
        let delta = delay.as_nanos().min(i64::MAX as u128) as u64;
        const SECOND: u32 = 1_000_000_000;
        // 0x162a9c9 preserves a leap second until the addition exits it.
        if nanos >= SECOND {
            if u64::from(nanos) + delta < 2_000_000_000 {
                return Self {
                    share_fraction: entry.weight,
                    unlock_time: GateDateTime {
                        date_days: days,
                        seconds,
                        nanos: nanos + delta as u32,
                    },
                };
            }
            nanos -= SECOND;
        }
        let elapsed = u64::from(seconds) * u64::from(SECOND) + u64::from(nanos) + delta;
        let whole = elapsed / u64::from(SECOND);
        let day = days + (whole / 86_400) as i32;
        let unlock_time = if day > 95_745_399 {
            // 0x44ab9cf selects the entire maximum timestamp at 0x4679d0.
            GateDateTime {
                date_days: 95_745_399,
                seconds: 86_399,
                nanos: 999_999_999,
            }
        } else {
            GateDateTime {
                date_days: day,
                seconds: (whole % 86_400) as u32,
                nanos: (elapsed % u64::from(SECOND)) as u32,
            }
        };
        Self {
            share_fraction: entry.weight,
            unlock_time,
        }
    }
}

/// Inputs to [`evaluate_withdraw_gate`] (`0x44ab4a0`).
#[derive(Clone, Debug)]
pub struct WithdrawGateRequest {
    pub vault_tag: u64,
    pub vault_leader_key: Address,
    pub self_leader_key: Address,
    pub depositor: Address,
    pub child_vaults: Vec<Address>,
    pub request_time: GateDateTime,
    /// `mode == 1`: withdraw explicit `requested_amount`; otherwise withdraw full `available`.
    pub mode: u64,
    pub requested_amount: u64,
    pub available_amount: u64,
    /// `mode2 == 1`: enforce `base - taken >= min_remaining_vault`.
    pub enforce_min_remaining: bool,
    pub min_remaining_vault: i64,
    pub locked_amount: i64,
    pub kind_flag: bool,
}

/// Terminal outcome of [`evaluate_withdraw_gate`] (`0x44ab4a0`).
#[derive(Clone, Debug, PartialEq)]
pub enum WithdrawGateOutcome {
    Rejected {
        code: u16,
    },
    RatioInvalidPanic,
    BaseInvalidPanic,
    Admitted {
        kind: u8,
        shown_ratio: Option<f64>,
        taken: i64,
        ratio: f64,
        vault_equity: i64,
        sum_overflows: usize,
    },
}

/// Evaluates node #115's vault withdrawal admission gate `0x44ab4a0`.
///
/// `depositor.unlock_time` is the already-computed `deposit_time + lock_duration`
/// unlock threshold (matching `date_gate` in `vaults-withdraw-gate-115`).
pub fn evaluate_withdraw_gate<E>(
    req: &WithdrawGateRequest,
    depositors: &BTreeMap<Address, WithdrawDepositor>,
    mut equity_of: E,
) -> WithdrawGateOutcome
where
    E: FnMut(Address) -> i64,
{
    let (base, sum_overflows) = equity(req, req.vault_tag == 2, &mut |_| {}, |key, _| {
        Ok::<_, std::convert::Infallible>(equity_of(key))
    })
    .unwrap();
    let entry = match eligible(req, depositors, base) {
        Ok(entry) => entry,
        Err(code) => return WithdrawGateOutcome::Rejected { code },
    };
    decide(req, entry, base, sum_overflows, req.available_amount)
}

use crate::weight_update::{
    amount::{BaseOverflow, BaseStop, IndexedOverflow},
    BaseLedger, LedgerInputs,
};

#[derive(Debug, PartialEq, Eq)]
pub enum WithdrawDiagnostic {
    Equity(Address, IndexedOverflow),
    /// The child whose addition saturated in the gate or the subsequent cap walk.
    ChildSum(Address),
    Leader(crate::lifecycle::LeaderOverflow),
    Base(BaseOverflow),
}

#[derive(Debug, PartialEq, Eq)]
pub enum WithdrawStop {
    Equity(Address, BaseStop),
    Base(BaseStop),
}

/// Resolve the 0x44aba41 call against stable logical ledger rows. Ignores
/// available_amount. The date threshold and late locked_amount are supplied.
pub fn evaluate_ledger_withdrawal(
    req: &WithdrawGateRequest,
    depositors: &BTreeMap<Address, WithdrawDepositor>,
    ledger: &BaseLedger,
    inputs: &LedgerInputs<'_>,
    mut report: impl FnMut(WithdrawDiagnostic),
) -> Result<WithdrawGateOutcome, WithdrawStop> {
    let (base, sum_overflows) =
        ledger_equity(req, req.vault_tag == 2, ledger, inputs, &mut report)?;
    let entry = match eligible(req, depositors, base) {
        Ok(entry) => entry,
        Err(code) => return Ok(WithdrawGateOutcome::Rejected { code }),
    };
    let available = max_ledger_withdrawable(req, depositors, ledger, inputs, report)?;
    Ok(decide(req, entry, base, sum_overflows, available))
}

/// Ledger-backed 0x44abfb0 before admission checks. Only the vault,
/// relationship, children and depositor identities from the request apply.
/// A missing depositor skips conversion but still reads vault equity.
pub fn max_ledger_withdrawable(
    req: &WithdrawGateRequest,
    depositors: &BTreeMap<Address, WithdrawDepositor>,
    ledger: &BaseLedger,
    inputs: &LedgerInputs<'_>,
    mut report: impl FnMut(WithdrawDiagnostic),
) -> Result<u64, WithdrawStop> {
    // 0x44abfdb checks a dword, unlike the gate at 0x44ab4f6.
    let (total, _) = ledger_equity(req, req.vault_tag as u32 == 2, ledger, inputs, &mut report)?;
    let Some(entry) = depositors.get(&req.depositor) else {
        return Ok(0);
    };
    let share = crate::lifecycle::max_withdrawable_reporting(
        total,
        entry.share_fraction,
        req.depositor == req.self_leader_key,
        |event| report(WithdrawDiagnostic::Leader(event)),
    );
    // 0x44ac532 uses mode one even when the share is zero. No held
    // or third-store credit enters the signed minimum at 0x44ac53d.
    let converted = match ledger.rows.get(&req.vault_leader_key) {
        None => 0,
        Some(row) => {
            row.convert_rows(inputs.parameters, |e| report(WithdrawDiagnostic::Base(e)))
                .map_err(WithdrawStop::Base)?
                .total
        }
    };
    Ok(share.min(converted.max(0) as u64))
}

fn ledger_equity(
    req: &WithdrawGateRequest,
    children: bool,
    ledger: &BaseLedger,
    inputs: &LedgerInputs<'_>,
    report: &mut impl FnMut(WithdrawDiagnostic),
) -> Result<(i64, usize), WithdrawStop> {
    equity(req, children, report, |key, report| {
        ledger
            .amount(key, inputs, |e| report(WithdrawDiagnostic::Equity(key, e)))
            .map_err(|e| WithdrawStop::Equity(key, e))
    })
}

fn equity<E, R: FnMut(WithdrawDiagnostic)>(
    req: &WithdrawGateRequest,
    children: bool,
    report: &mut R,
    mut read: impl FnMut(Address, &mut R) -> Result<i64, E>,
) -> Result<(i64, usize), E> {
    let mut total = read(req.vault_leader_key, report)?;
    let mut overflows = 0;
    if children {
        for &child in &req.child_vaults {
            let (next, overflow) = sat_add_i64(total, read(child, report)?);
            if overflow {
                report(WithdrawDiagnostic::ChildSum(child));
                overflows += 1;
            }
            total = next;
        }
    }
    Ok((total, overflows))
}

fn eligible<'a>(
    req: &WithdrawGateRequest,
    depositors: &'a BTreeMap<Address, WithdrawDepositor>,
    total: i64,
) -> Result<&'a WithdrawDepositor, u16> {
    if total <= 0 {
        return Err(ERR_NONPOSITIVE_VAULT_EQUITY);
    }
    let entry = depositors
        .get(&req.depositor)
        .ok_or(ERR_MISSING_DEPOSITOR)?;
    if req.vault_tag as u32 != 1 && req.request_time < entry.unlock_time {
        return Err(ERR_LOCKUP_NOT_EXPIRED);
    }
    Ok(entry)
}

fn decide(
    req: &WithdrawGateRequest,
    entry: &WithdrawDepositor,
    base: i64,
    sum_overflows: usize,
    available: u64,
) -> WithdrawGateOutcome {
    let bypass_lock = req.vault_tag as u32 == 1;
    let explicit_amount = req.mode == 1;
    let amount = if explicit_amount {
        req.requested_amount
    } else {
        available
    };

    let frac = entry.share_fraction;
    let base_f = base as f64;
    let lo = (amount as f64) / USD_SCALE;
    let hi = base_f / USD_SCALE;
    let ratio = lo / hi;
    if !ratio.is_finite() || hi < TINY_EPS {
        return if explicit_amount {
            WithdrawGateOutcome::RatioInvalidPanic
        } else {
            WithdrawGateOutcome::BaseInvalidPanic
        };
    }

    if ratio > frac || MIN_WITHDRAW_RATIO > ratio {
        return WithdrawGateOutcome::Rejected {
            code: ERR_RATIO_OUT_OF_RANGE,
        };
    }

    // At 0x44abbc2 and 0x44abdbb the gate tests the product for
    // finiteness before conversion, including overflow from finite inputs.
    let limit = finite_clamp_i64(frac * base_f);
    if limit > 0 && (limit as u64) > amount {
        let diff = (limit as i128) - (amount as i128);
        if diff < EXCESS_DUST_THRESHOLD as i128 {
            return WithdrawGateOutcome::Rejected {
                code: ERR_REMAINING_BELOW_DUST,
            };
        }
    }

    if amount > available {
        return WithdrawGateOutcome::Rejected {
            code: ERR_EXCEEDS_AVAILABLE,
        };
    }

    if req.depositor == req.self_leader_key {
        let diff = frac - ratio;
        let slack = (1.0 - ratio) * SELF_SLACK_FACTOR;
        if slack > MIN_WITHDRAW_RATIO + diff {
            return WithdrawGateOutcome::Rejected {
                code: ERR_LEADER_SLACK_VIOLATION,
            };
        }
        if finite_clamp_i64(diff * base_f) < LEADER_MIN_REMAINING_EQUITY {
            return WithdrawGateOutcome::Rejected {
                code: ERR_LEADER_MIN_REMAINING,
            };
        }
    }

    let product = base_f * ratio;
    let taken = sat_trunc_i64(product);

    if req.enforce_min_remaining {
        let (left, _) = sat_sub_i64(base, taken);
        if left < req.min_remaining_vault {
            return WithdrawGateOutcome::Rejected {
                code: ERR_VAULT_BELOW_MIN_REMAINING,
            };
        }
    }

    if bypass_lock {
        return WithdrawGateOutcome::Admitted {
            kind: 0,
            shown_ratio: Some(product),
            taken,
            ratio,
            vault_equity: base,
            sum_overflows,
        };
    }

    if taken <= req.locked_amount {
        if req.kind_flag {
            WithdrawGateOutcome::Admitted {
                kind: 1,
                shown_ratio: Some(ratio),
                taken,
                ratio,
                vault_equity: base,
                sum_overflows,
            }
        } else {
            WithdrawGateOutcome::Admitted {
                kind: 0,
                shown_ratio: None,
                taken,
                ratio,
                vault_equity: base,
                sum_overflows,
            }
        }
    } else {
        let shown = if ratio > KIND_RATIO_FLOOR {
            ratio
        } else {
            KIND_RATIO_FLOOR
        };
        WithdrawGateOutcome::Admitted {
            kind: 1,
            shown_ratio: Some(shown),
            taken,
            ratio,
            vault_equity: base,
            sum_overflows,
        }
    }
}
