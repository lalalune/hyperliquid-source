//! Arm 13 after parent and subset checks. 0x447adf0 builds fills against
//! the first child in address order. Each accepted pair settles immediately.

use super::{
    Address, Admission, BTreeMap, BTreeSet, Context, DispatchError, HandlerContext, Moment,
};
use clearinghouse::position_risk::{evaluate_margin_test, MarginTestInput, MarginTestOutcome};
use node115_quantity_source::Account;
use vaults::amount::{base_entry_amount, ConversionMode, ConversionRow};

pub mod position;
mod settlement;
use position::{Change, Position, Report, Stop};
pub use settlement::Fees;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub children: BTreeSet<Address>,
    pub perps: BTreeSet<usize>,
}

/// +0x18, +0x1c of the market and the first leverage row from 0x3c43150.
#[derive(Clone, Copy, Debug, Default)]
pub struct Market {
    pub table_id: u32,
    pub mode: u8,
    pub first_divisor: Option<u8>,
}

/// Remaining fields of the 64-byte value beyond the shared size, mode
/// and leverage in node115_quantity_source::Position.
#[derive(Debug, Default, Clone, Copy)]
pub struct Details {
    pub accumulator: i64,
    pub word18: u64,
    pub word20: u64,
    pub word28: u64,
    pub word30: u64,
    pub word38: u64,
}

#[derive(Debug, Default)]
pub struct Netting {
    /// Exchange +0x38. This is advanced even on a failed margin test.
    pub next_id: u64,
    /// DEX +0xa8. This secondary index can have a different old size.
    pub quantities: node115_quantity_notification::Context,
    /// Account +0x20. Absent counts start at the number of nonzero rows.
    pub position_counts: BTreeMap<Address, u64>,
    /// DEX +0x110. Updated only on a transition through zero.
    pub active_users: BTreeSet<Address>,
    /// DEX +0xf0 and +0x380, keyed by perpetual index.
    pub absolute_sizes: BTreeMap<usize, i64>,
    pub absolute_notionals: BTreeMap<usize, i64>,
    /// +0x378 is not the signed minimum when this is present. The selected
    /// recipient is at +0x70 or +0x9a of the object referenced by +0x4a0.
    pub dex_recipient: Option<Address>,
    /// On a named DEX, Some means +0x408 is i64::MIN + 1. Entries
    /// project the multiplier and byte at offsets 0 and 8 of each
    /// 48-byte row of the +0x3c0 index.
    pub fee_scales: Option<BTreeMap<usize, (f64, u8)>>,
    /// +0x4e8. Special addresses bypass this accumulation.
    pub zero_fee_volume: u64,
    pub markets: Vec<Market>,
    pub details: BTreeMap<(Address, usize), Details>,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Side {
    pub user: Address,
    pub before: i64,
    pub id: u64,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Fill {
    /// Side zero adds the quantity, side one subtracts it.
    pub sides: [Side; 2],
    pub fees: [Option<Fees>; 2],
    pub price: u64,
    pub asset: usize,
    pub quantity: u64,
    pub notional: u64,
    pub time: Moment,
    /// Byte at fill +0x274. This is one for an excess in the later child.
    pub later_side: u8,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Diagnostic {
    SumOverflow,
    DifferenceOverflow,
    Position(Report),
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ResultRows {
    pub fills: BTreeMap<usize, Vec<Fill>>,
    pub diagnostics: Vec<Diagnostic>,
}

/// Event sinks accompanying DEX 0.
pub trait Effects {
    /// 0x276d4d0, once per nonempty asset, after all settlement.
    fn record(&mut self, rows: &[Fill], flags: u32);
    /// 0x2419810 receives the accumulated events.
    fn finish(&mut self);
}

fn size(ledger: &Context, user: Address, asset: usize) -> i64 {
    ledger
        .accounts
        .get(&user)
        .and_then(|row| row.positions.iter().find(|p| p.key == asset as u64))
        .map_or(0, |p| p.size)
}

fn price(oracles: &[i64], asset: usize) -> Result<u64, DispatchError> {
    oracles
        .get(asset % 10_000)
        .map(|&x| x as u64)
        .ok_or(DispatchError::InvalidReference(0x158))
}

// 0x469ba11 selects 0x3beb980 with include_tagged=0, mode=1.
// Account visitation order is significant for saturating sums.
fn totals(oracles: &[i64], account: &Account) -> Result<(i64, i64), DispatchError> {
    let mut total = account.base;
    let mut required = 0u64;
    for p in account.positions.iter().filter(|p| p.tag == 0) {
        let amount = base_entry_amount(
            ConversionRow {
                tag: 0,
                divisor: p.divisor.into(),
                offset: 0,
                multiplier: p.size,
                precision: 0,
            },
            price(oracles, p.key as usize)?,
            ConversionMode::DirectDivisor,
            0,
            |_, _, _| unreachable!(),
        )
        .map_err(|_| DispatchError::VaultArithmetic)?;
        total = total.saturating_add(amount.first);
        required = required.saturating_add(amount.second);
    }
    Ok((
        total,
        i64::try_from(required).map_err(|_| DispatchError::VaultArithmetic)?,
    ))
}

impl Netting {
    fn market(&self, asset: usize) -> Result<Market, DispatchError> {
        self.markets
            .get(asset)
            .copied()
            .filter(|_| asset < 10_000)
            .ok_or(DispatchError::InvalidReference(0x10))
    }

    // 0x42051d0 returns a copy on a hit. On a miss 0x420adb0 reads
    // the first divisor, caps its low byte at 20, or uses three.
    fn position(
        &self,
        account: &Account,
        user: Address,
        asset: usize,
    ) -> Result<Position, DispatchError> {
        if let Some(row) = account.positions.iter().find(|p| p.key == asset as u64) {
            let extra = self
                .details
                .get(&(user, asset))
                .copied()
                .unwrap_or_default();
            return Ok(Position {
                mode: row.tag,
                divisor: row.divisor,
                size: row.size,
                accumulator: extra.accumulator,
                word18: extra.word18,
                word20: extra.word20,
                word28: extra.word28,
                word30: extra.word30,
                word38: extra.word38,
            });
        }
        let market = self.market(asset)?;
        Ok(Position {
            mode: u32::from(market.mode != 0),
            divisor: u32::from(market.first_divisor.unwrap_or(3).min(20)),
            word38: u64::from(market.table_id),
            ..Default::default()
        })
    }

    fn margin(
        &self,
        ledger: &Context,
        fill: &Fill,
        index: usize,
        diagnostics: &mut Vec<Diagnostic>,
    ) -> Result<MarginTestOutcome, DispatchError> {
        use DispatchError::VaultArithmetic;
        let user = fill.sides[index].user;
        let empty = Account::default();
        let account = ledger.accounts.get(&user).unwrap_or(&empty);
        let (route_a, route_b) = totals(&ledger.oracles, account)?;
        let available = route_a.saturating_sub(route_b).max(0);
        let Some(floor) = account.base.checked_sub(available) else {
            return Ok(MarginTestOutcome::Rejected);
        };
        let mut position = self.position(account, user, fill.asset)?;
        let quantity = i64::try_from(fill.quantity).map_err(|_| VaultArithmetic)?;
        let delta = if index == 0 { quantity } else { -quantity };
        let unit = price(&ledger.oracles, fill.asset)?;
        let mut reports = Vec::new();
        let change = Change {
            price: fill.price,
            delta,
            balance: account.base,
            floor,
            cap: unit,
        };
        let outcome = position.update(change, &mut reports);
        diagnostics.extend(reports.into_iter().map(Diagnostic::Position));
        let extra = match outcome {
            Ok(value) => value,
            Err(Stop::Rejected) => return Ok(MarginTestOutcome::Rejected),
            Err(Stop::ZeroDivisor | Stop::FeeOutOfRange) => return Err(VaultArithmetic),
        };
        evaluate_margin_test(MarginTestInput {
            route_a,
            route_b,
            account_acc: account.base,
            eval_tag: position.mode as u8,
            extra,
            unit: unit as i64,
            delta,
            third: position.size,
            second: position.accumulator,
        })
        .ok_or(VaultArithmetic)
    }

    fn sides(&mut self, ledger: &Context, asset: usize, users: [Address; 2]) -> [Side; 2] {
        users.map(|user| {
            let before = size(ledger, user, asset);
            let id = self.next_id;
            self.next_id = id.saturating_add(1);
            Side { user, before, id }
        })
    }
}

impl Admission<'_> {
    /// Resume the already admitted sets on the original exchange.
    pub fn finish_child_netting(
        &mut self,
        request: Request,
        ctx: &HandlerContext,
        book: &mut Netting,
        effects: &mut impl Effects,
    ) -> Result<ResultRows, DispatchError> {
        let mut result = ResultRows::default();
        let mut children = request.children.iter().copied();
        if request.children.len() <= 1 || request.perps.is_empty() {
            return Ok(result);
        };
        let first = children.next().unwrap();
        let time = ctx.now.ok_or(DispatchError::MissingTime)?;
        let quotes = crate::fees::Quotes {
            mode: ctx.mode_b9a,
            accounts: &self.accounts.sub_accounts,
            parameters: &self.accounts.fees,
            referred: &self.accounts.referred,
            volumes: &self.accounts.referrals.volume_rows,
        };
        let ledger = self
            .accounts
            .weight_ledger
            .as_mut()
            .ok_or(DispatchError::MissingDexRoot)?;
        let reciprocal = 1. / request.children.len() as f64;
        for asset in request.perps {
            let mut sum = 0i64;
            for &user in &request.children {
                let current = size(ledger, user, asset);
                sum = sum.checked_add(current).unwrap_or_else(|| {
                    result.diagnostics.push(Diagnostic::SumOverflow);
                    sum.saturating_add(current)
                });
            }
            // 0x447b588 multiplies by the previously rounded reciprocal.
            let target = (sum as f64 * reciprocal) as i64;
            let mark = price(&ledger.oracles, asset)?;
            if ctx.mode_b9a == 2 && book.market(asset)?.mode == 2 {
                continue;
            }
            for user in children.clone() {
                let current = size(ledger, user, asset);
                let difference = current.checked_sub(target).unwrap_or_else(|| {
                    result.diagnostics.push(Diagnostic::DifferenceOverflow);
                    current.saturating_sub(target)
                });
                if difference == 0 {
                    continue;
                }
                let excess = difference > 0;
                let users = if excess { [first, user] } else { [user, first] };
                let sides = book.sides(ledger, asset, users);
                let quantity = difference.unsigned_abs();
                let Some(notional) = mark.checked_mul(quantity).filter(|&n| n < i64::MAX as u64)
                else {
                    continue;
                };
                let mut fill = Fill {
                    sides,
                    fees: [None; 2],
                    price: mark,
                    asset,
                    quantity,
                    notional,
                    time,
                    later_side: u8::from(excess),
                };
                // 0x44868b7 always evaluates the second side.
                let buy = book.margin(ledger, &fill, 0, &mut result.diagnostics)?;
                let sell = book.margin(ledger, &fill, 1, &mut result.diagnostics)?;
                if buy == MarginTestOutcome::Pass && sell == MarginTestOutcome::Pass {
                    book.settle(
                        &mut self.accounts.vaults,
                        ledger,
                        &quotes,
                        &mut fill,
                        &mut result.diagnostics,
                    )?;
                    result.fills.entry(asset).or_default().push(fill);
                }
            }
        }
        for rows in result.fills.values() {
            effects.record(rows, 0x50005);
        }
        effects.finish();
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netting_position_lookup_projects_a_copy_and_defaults_only_on_a_miss() {
        let user = [9; 20];
        let mut book = Netting::default();
        let mut account = Account::default();
        assert_eq!(
            book.position(&account, user, 0),
            Err(DispatchError::InvalidReference(0x10))
        );
        for (mode, first_divisor, expected) in [
            (0, Some(7), 7),
            (1, None, 3),
            (2, Some(49), 20),
            (1, Some(0), 0),
        ] {
            book.markets = vec![Market {
                mode,
                first_divisor,
                table_id: 71,
            }];
            let row = book.position(&account, user, 0).unwrap();
            assert_eq!(
                (row.divisor, row.mode, row.word38),
                (expected, u32::from(mode != 0), 71)
            );
        }
        account.positions.push(node115_quantity_source::Position {
            key: 0,
            tag: 1,
            divisor: 9,
            size: 22,
        });
        book.details.insert(
            (user, 0),
            Details {
                accumulator: 45,
                word30: 95,
                ..Default::default()
            },
        );
        book.markets.clear();
        let row = book.position(&account, user, 0).unwrap();
        assert_eq!(
            (row.divisor, row.size, row.accumulator, row.word30),
            (9, 22, 45, 95)
        );
    }

    #[test]
    fn netting_margin_excludes_tagged_rows_before_lookup_and_uses_uncapped_divisor() {
        use node115_quantity_source::Position;
        let ledger = Context {
            accounts: Default::default(),
            oracles: vec![6],
            reserves: Default::default(),
            cap: 1,
        };
        let account = Account {
            base: 2,
            positions: vec![
                Position {
                    key: 8,
                    tag: 1,
                    divisor: 0,
                    size: 50,
                },
                Position {
                    key: 10_000,
                    tag: 0,
                    divisor: 7,
                    size: -5,
                },
            ],
        };
        assert_eq!(totals(&ledger.oracles, &account), Ok((-28, 4)));
    }
}
