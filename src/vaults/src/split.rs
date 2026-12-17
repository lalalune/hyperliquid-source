//! Vault share-split & profit-commission settlement body (`0x44af2f0`).
//!
//! Anchored to node #115 evidence packet `research/work-items/vaults-split-body-115`.

pub mod availability;
mod live;
pub use live::{settle_live_split, LiveDiagnostic, LiveStop};

use std::collections::BTreeMap;
use std::convert::Infallible;

use crate::amount::{packed_amount_reporting, prepare_packed_weight, WeightDiagnostic};
use crate::weight_update::amount::{BaseStop, IndexedAmounts};
use crate::weight_update::{AmountOwner, Movement, Value, WeightChange};

use crate::{checked_ratio, sat_add_i64, sat_sub_i64, sat_trunc_i64, Address, TINY_EPS, USD_SCALE};

/// Depositor record subset read and updated by `0x44af2f0`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SplitEntry {
    /// Share fraction `v` (`f64`).
    pub share_fraction: f64,
    /// Cost-basis units (`i64`, subtracted unsigned-saturating on withdrawal).
    pub basis_units: i64,
    /// Cumulative net withdrawal / PnL slot 3 (`i64`).
    pub net_slot: i64,
}

/// Request inputs to [`execute_vault_split`] (`0x44af2f0`).
#[derive(Clone, Debug)]
pub struct SplitRequest {
    /// Only the low dword selects child traversal (0x44af376 and 0x44ada58).
    pub vault_tag: u64,
    pub vault: Address,
    pub leader: Address,
    pub depositor: Address,
    pub child_vaults: Vec<Address>,
    pub ratio: f64,
    pub commission_rate: f64,
    pub limit: i64,
    /// Liquid balance read before the split check, and re-read before debit.
    pub first_balance: i64,
    pub second_balance: i64,
}

/// Mutable state mutated by [`execute_vault_split`].
#[derive(Clone, Debug)]
pub struct SplitState {
    pub counter: i64,
    pub entries: BTreeMap<Address, SplitEntry>,
}

/// Settlement receipt returned on successful split (`0x44af2f0`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SplitReceipt {
    pub limit_usd: f64,
    pub leader_commission_usd: f64,
    pub closing_gap_usd: f64,
    pub basis_units_usd: f64,
    pub depositor_keep_usd: f64,
    pub vault: Address,
    pub depositor: Address,
    pub depositor_keep_raw: i64,
    pub leader_payout_raw: i64,
    pub leader_recipient: Option<Address>,
    pub debit_spend: i64,
    pub apply_negative_delta: i64,
}

/// Outcome of [`execute_vault_split`] (`0x44af2f0`).
#[derive(Clone, Debug, PartialEq)]
pub enum SplitOutcome {
    None,
    InsufficientLiquidBalance,
    NegativeUnitsPanic,
    MissingAfterApplyPanic,
    Settled(SplitReceipt),
}

/// Float-to-`i64` cast of `0x44af2f0` (`vaults-split-body-115`).
///
/// The native cast returns `0` for a non-finite product (NaN or `±inf`) and
/// saturates finite out-of-range products; it does NOT saturate an infinity
/// to `i64::MAX`/`i64::MIN` the way Rust's `f64 as i64` does. The packet's
/// rule list (`cast` in steps 3, 9, 12, 14) was validated against the real
/// bytes on 10,030 generated cases plus 30 named cases with 0 mismatches,
/// and "cast saturates an infinity" is one of its refused wrong readings.
fn split_cast(x: f64) -> i64 {
    if x.is_finite() {
        sat_trunc_i64(x)
    } else {
        0
    }
}

/// Executes node #115's vault share-split body `0x44af2f0`.
///
/// - `equity_of(addr)` supplies each vault's signed equity from `0x44a9430`.
/// - `apply_reweight(&mut state, depositor, negative_delta, total)` models
///   the inner `0x44ad9e0` weight-rebalance call between the debit and re-lookup.
pub fn execute_vault_split<E, A>(
    req: &SplitRequest,
    state: &mut SplitState,
    equity_of: E,
    apply_reweight: A,
) -> SplitOutcome
where
    E: FnMut(Address) -> i64,
    A: FnMut(&mut SplitState, Address, i64, i64),
{
    execute_split_with_ledger(
        req,
        state,
        equity_of,
        apply_reweight,
        &mut req.fixed_balances(),
    )
}

/// Split with caller-supplied amount and reweight helpers. The ledger
/// receives arithmetic diagnostics in order, including on early returns.
pub fn execute_split_with_ledger(
    req: &SplitRequest,
    state: &mut SplitState,
    equity_of: impl FnMut(Address) -> i64,
    mut apply_reweight: impl FnMut(&mut SplitState, Address, i64, i64),
    ledger: &mut impl SplitLedger,
) -> SplitOutcome {
    split_with_equity(
        req,
        state,
        equity_of,
        ledger,
        Ok,
        |lookup, _, key| Ok::<_, Infallible>(lookup(key)),
        |state, key, delta, total, _, _| {
            apply_reweight(state, key, delta, total);
            Ok(())
        },
    )
    .unwrap()
}

/// Run the split with the normal weight update at 0x44afcdd. Amount calls
/// must return normally. A positive delta repeats the owner and qualifying
/// child lookups using the same source as the initial equity calculation.
/// The reporter receives diagnostics from the nested weight update only.
pub fn execute_reweighted_split(
    req: &SplitRequest,
    state: &mut SplitState,
    equity_of: impl FnMut(Address) -> i64,
    report: impl FnMut(crate::weight_update::OverflowSite),
) -> SplitOutcome {
    split_with_equity(
        req,
        state,
        equity_of,
        &mut req.fixed_balances(),
        Ok,
        |lookup, _, key| Ok::<_, Infallible>(lookup(key)),
        |state, key, delta, total, equity, _| {
            let change =
                WeightChange::prepare_with_lookups(total, delta, owner(req), equity, report);
            rewrite(state, key, change);
            Ok(())
        },
    )
    .unwrap()
}

fn owner(req: &SplitRequest) -> AmountOwner<'_> {
    AmountOwner {
        key: req.vault,
        mode: req.vault_tag as u32,
        children: Some(&req.child_vaults),
    }
}

fn rewrite(state: &mut SplitState, key: Address, change: WeightChange) {
    // The first lookup already established occupancy. Only ratios are
    // rewritten, so neither the vacancy seed nor row tails are consumed.
    let mut weights = state
        .entries
        .iter()
        .map(|(&address, entry)| {
            (
                address,
                Value {
                    ratio: entry.share_fraction,
                    tail: [0; 40],
                },
            )
        })
        .collect();
    change.write_back(&mut weights, key, [0; 12]);
    for (address, entry) in &mut state.entries {
        entry.share_fraction = weights[address].ratio;
    }
}

/// Packed inputs visible at one of the two split amount walks.
#[derive(Clone, Copy)]
pub struct SplitAmounts<'a> {
    pub amounts: &'a IndexedAmounts<'a>,
    pub values: &'a [[u64; 12]],
}

#[derive(Debug, PartialEq, Eq)]
pub enum SplitStop {
    Initial(Address, BaseStop),
    AfterDebit(Address, BaseStop),
}

/// Use the same view twice for stable inputs. A second view can model
/// changes across the external debit. Stops describe the state at the
/// failing call, without predicting unwind or transaction rollback.
pub fn execute_packed_split(
    req: &SplitRequest,
    state: &mut SplitState,
    initial: SplitAmounts<'_>,
    after_debit: SplitAmounts<'_>,
    report: impl FnMut(WeightDiagnostic),
) -> Result<SplitOutcome, SplitStop> {
    settle_packed_split(
        req,
        state,
        initial,
        after_debit,
        &mut req.fixed_balances(),
        report,
    )
}

/// External calls made by the split around weight writeback.
pub trait SplitLedger<B = i64> {
    fn balance(&mut self, vault: Address) -> B;
    fn apply(&mut self, movement: Movement, counter: &mut i64);
    fn overflow(&mut self, site: CounterOverflow);
    fn arithmetic(&mut self, _site: SplitArithmetic) {}
}

/// Returning arithmetic diagnostics outside the movement helpers and
/// aggregate counter. Each corresponds to a distinct call via 0x64e4ea8.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitArithmetic {
    ChildSum,
    Cut,
    Remainder,
    BalanceGap,
    RepeatedGap,
    AdjustedRemainder,
    Basis,
    Profit,
    Keep,
    Net,
    Limit,
    ClosingGap,
}

/// Returning diagnostics at 0x44b02cd, 0x44b0468 and 0x44b0369.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CounterOverflow {
    Debit,
    Leader,
    Depositor,
}

/// The row helper reports before storing +0x48. Its caller separately
/// checks the aggregate at +0x4a8, even when the row saturated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitOverflow {
    Arithmetic(SplitArithmetic),
    Row(Movement),
    Counter(CounterOverflow),
}

/// Logical ledger for settle_packed_split. Supply availability separately
/// from equity. Packed views must agree with these rows at each lookup.
pub struct SplitBase<'a, B, R> {
    pub base: &'a mut crate::weight_update::BaseLedger,
    pub available: B,
    pub report: R,
}

impl<B: FnMut(Address) -> i64, R: FnMut(SplitOverflow)> SplitLedger for SplitBase<'_, B, R> {
    fn balance(&mut self, vault: Address) -> i64 {
        (self.available)(vault)
    }

    fn apply(&mut self, movement: Movement, _: &mut i64) {
        self.base
            .apply(movement, || (self.report)(SplitOverflow::Row(movement)));
    }

    fn overflow(&mut self, site: CounterOverflow) {
        (self.report)(SplitOverflow::Counter(site));
    }

    fn arithmetic(&mut self, site: SplitArithmetic) {
        (self.report)(SplitOverflow::Arithmetic(site));
    }
}

struct FixedBalances(std::array::IntoIter<i64, 2>);

impl SplitRequest {
    fn fixed_balances(&self) -> FixedBalances {
        FixedBalances([self.first_balance, self.second_balance].into_iter())
    }
}

impl SplitLedger for FixedBalances {
    fn balance(&mut self, _: Address) -> i64 {
        self.0.next().unwrap()
    }
    fn apply(&mut self, _: Movement, _: &mut i64) {}
    fn overflow(&mut self, _: CounterOverflow) {}
}

/// Both balance reads come from the ledger. The request balance fields
/// only supply the fixed inputs for the other split entry points.
/// At each ledger call the helper sees the old signed counter and may
/// update it. The caller reloads that word before applying its own delta.
/// The vault debit precedes the second amount walk. The optional leader
/// credit and unconditional depositor credit follow the basis store.
/// Supply the packed view expected after the debit, even for a zero spend.
pub fn settle_packed_split(
    req: &SplitRequest,
    state: &mut SplitState,
    initial: SplitAmounts<'_>,
    after_debit: SplitAmounts<'_>,
    ledger: &mut impl SplitLedger,
    report: impl FnMut(WeightDiagnostic),
) -> Result<SplitOutcome, SplitStop> {
    split_with_equity(
        req,
        state,
        report,
        ledger,
        Ok,
        |report, _, key| {
            let (amount, _) =
                packed_amount_reporting(&key, initial.amounts, initial.values, |event| {
                    report(WeightDiagnostic::Conversion(key, event))
                })
                .map_err(|stop| SplitStop::Initial(key, stop))?;
            for event in amount.overflows {
                report(WeightDiagnostic::Settlement(key, event));
            }
            Ok(amount.value)
        },
        |state, key, delta, total, report, _| {
            let change = prepare_packed_weight(
                total,
                delta,
                owner(req),
                after_debit.amounts,
                after_debit.values,
                report,
            )
            .map_err(|(address, stop)| SplitStop::AfterDebit(address, stop))?;
            rewrite(state, key, change);
            Ok(())
        },
    )
}

fn split_with_equity<C, E, B, L: SplitLedger<B>>(
    req: &SplitRequest,
    state: &mut SplitState,
    mut context: C,
    ledger: &mut L,
    resolve: impl Fn(B) -> Result<i64, E>,
    mut equity_of: impl FnMut(&mut C, &mut L, Address) -> Result<i64, E>,
    apply_reweight: impl FnOnce(&mut SplitState, Address, i64, i64, &mut C, &mut L) -> Result<(), E>,
) -> Result<SplitOutcome, E> {
    let mut total = equity_of(&mut context, ledger, req.vault)?;
    if req.vault_tag as u32 == 2 && !req.child_vaults.is_empty() {
        for &child in &req.child_vaults {
            let (sum, overflow) = sat_add_i64(total, equity_of(&mut context, ledger, child)?);
            if overflow {
                ledger.arithmetic(SplitArithmetic::ChildSum);
            }
            total = sum;
        }
    }

    let cut = split_cast(req.ratio * (total as f64));
    let (rest, overflow) = sat_sub_i64(total, cut);
    if overflow {
        ledger.arithmetic(SplitArithmetic::Cut);
    }
    let (base, overflow) = sat_sub_i64(total, rest);
    if overflow {
        ledger.arithmetic(SplitArithmetic::Remainder);
    }

    let Some(&entry_before) = state.entries.get(&req.depositor) else {
        return Ok(SplitOutcome::None);
    };
    let v = entry_before.share_fraction;
    let units_before = entry_before.basis_units;

    let balance = resolve(ledger.balance(req.vault))?;
    let exact = (base as i128) - (balance as i128);
    let (diff, overflow) = sat_sub_i64(base, balance);
    if overflow {
        ledger.arithmetic(SplitArithmetic::BalanceGap);
    }
    let gap = diff.max(0);

    let (held, g) = if exact <= 0 {
        if req.ratio > v {
            return Ok(SplitOutcome::None);
        }
        (base, req.ratio)
    } else {
        let low = ((base as u64) as f64) / USD_SCALE;
        let high = ((balance as u64) as f64) / USD_SCALE;
        if TINY_EPS > low {
            return Ok(SplitOutcome::None);
        }
        let quotient = high / low;
        // 0x44b01c2 rejoins with the wrapped difference. The
        // following add at 0x44b01e9 checks overflow even though its
        // result does not participate in the floating point ratio.
        if overflow {
            ledger.arithmetic(SplitArithmetic::RepeatedGap);
        }
        if rest.checked_add(base.wrapping_sub(balance)).is_none() {
            ledger.arithmetic(SplitArithmetic::AdjustedRemainder);
        }
        let scaled = req.ratio * quotient;
        if scaled > v {
            return Ok(SplitOutcome::None);
        }
        (balance, scaled)
    };

    if units_before < 0 {
        return Ok(SplitOutcome::NegativeUnitsPanic);
    }

    let Some(q) = checked_ratio(g, v) else {
        return Ok(SplitOutcome::None);
    };
    let units = split_cast(q * (units_before as f64));
    if units < 0 {
        return Ok(SplitOutcome::None);
    }

    if held > resolve(ledger.balance(req.vault))? {
        return Ok(SplitOutcome::InsufficientLiquidBalance);
    }

    let spend = held.max(0);
    ledger.apply(Movement::Debit(req.vault, spend as u64), &mut state.counter);
    let (c1, overflow) = sat_sub_i64(state.counter, spend);
    if overflow {
        ledger.overflow(CounterOverflow::Debit);
    }
    state.counter = c1;

    let raw_apply = split_cast(g * (total as f64));
    let negative_delta = if raw_apply == i64::MIN {
        i64::MAX
    } else {
        -raw_apply
    };

    apply_reweight(
        state,
        req.depositor,
        negative_delta,
        total,
        &mut context,
        ledger,
    )?;

    let Some(entry_now) = state.entries.get_mut(&req.depositor) else {
        return Ok(SplitOutcome::MissingAfterApplyPanic);
    };
    let now_u64 = entry_now.basis_units as u64;
    let units_u64 = units as u64;
    entry_now.basis_units = if now_u64 < units_u64 {
        ledger.arithmetic(SplitArithmetic::Basis);
        0
    } else {
        (now_u64 - units_u64) as i64
    };

    let (left, overflow) = sat_sub_i64(held, units);
    if overflow {
        ledger.arithmetic(SplitArithmetic::Profit);
    }
    let raw_commission = split_cast((left as f64) * req.commission_rate);
    let leader_payout = raw_commission.max(0);
    if raw_commission > 0 {
        ledger.apply(
            Movement::Credit(req.leader, leader_payout as u64),
            &mut state.counter,
        );
        let (c2, overflow) = sat_add_i64(state.counter, leader_payout);
        if overflow {
            ledger.overflow(CounterOverflow::Leader);
        }
        state.counter = c2;
    }

    let (keep, overflow) = sat_sub_i64(held, leader_payout);
    if overflow {
        ledger.arithmetic(SplitArithmetic::Keep);
    }
    let paid = keep.max(0);
    ledger.apply(
        Movement::Credit(req.depositor, paid as u64),
        &mut state.counter,
    );
    let (c3, overflow) = sat_add_i64(state.counter, paid);
    if overflow {
        ledger.overflow(CounterOverflow::Depositor);
    }
    state.counter = c3;

    let (slot3, overflow) = sat_sub_i64(entry_now.net_slot, keep);
    if overflow {
        ledger.arithmetic(SplitArithmetic::Net);
    }
    entry_now.net_slot = slot3;

    let (gap_a, overflow) = sat_sub_i64(req.limit, held);
    if overflow {
        ledger.arithmetic(SplitArithmetic::Limit);
    }
    let (gap_b, overflow) = sat_sub_i64(gap_a, gap);
    if overflow {
        ledger.arithmetic(SplitArithmetic::ClosingGap);
    }

    Ok(SplitOutcome::Settled(SplitReceipt {
        limit_usd: (req.limit as f64) / USD_SCALE,
        leader_commission_usd: (leader_payout as f64) / USD_SCALE,
        closing_gap_usd: (gap_b as f64) / USD_SCALE,
        basis_units_usd: (units as f64) / USD_SCALE,
        depositor_keep_usd: (keep as f64) / USD_SCALE,
        vault: req.vault,
        depositor: req.depositor,
        depositor_keep_raw: keep,
        leader_payout_raw: leader_payout,
        leader_recipient: if raw_commission > 0 {
            Some(req.leader)
        } else {
            None
        },
        debit_spend: spend,
        apply_negative_delta: negative_delta,
    }))
}

#[test]
fn split_reweights_both_rows_before_settling_the_depositor() {
    // RE-001-node115-vault-weight-update/split-writeback, case 50.
    let req = SplitRequest {
        vault_tag: 0x4542_3f3c_0000_0002,
        vault: [0; 20],
        leader: [7; 20],
        depositor: [3; 20],
        child_vaults: vec![[1; 20], [5; 20]],
        ratio: 0.125,
        commission_rate: 0.1,
        limit: 100_000_000,
        first_balance: 1_000_000,
        second_balance: 1_000_000,
    };
    let mut state = SplitState {
        counter: 1_000_000_000,
        entries: BTreeMap::from([
            (
                req.depositor,
                SplitEntry {
                    share_fraction: 0.25,
                    basis_units: 5000,
                    net_slot: 4000,
                },
            ),
            (
                [5; 20],
                SplitEntry {
                    share_fraction: 0.125,
                    basis_units: 7000,
                    net_slot: -90,
                },
            ),
        ]),
    };
    let result = execute_reweighted_split(
        &req,
        &mut state,
        |key| match key[0] {
            0 => 4_000_000,
            1 => 3_000_000,
            5 => 1_000_000,
            _ => unreachable!(),
        },
        |_| unreachable!(),
    );
    assert!(matches!(result, SplitOutcome::Settled(_)));
    for row in state.entries.values() {
        assert_eq!(row.share_fraction.to_bits(), 4594314991293244562);
    }
    let payer = state.entries[&req.depositor];
    assert_eq!((payer.basis_units, payer.net_slot), (2500, -896250));
    let other = state.entries[&[5; 20]];
    assert_eq!((other.basis_units, other.net_slot), (7000, -90));
}
