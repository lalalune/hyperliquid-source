//! `withdraw3` of node #115 (`0x2c3edb0`), with its fee (`0x4482830`, `0x4482950`).
//!
//! [`check`] makes every decision before any change and returns what has to change.
//! Replayed against the target in RE-011-node115-withdraw3.
use crate::{
    selection::{DispatchError, HandlerContext},
    transfers::parse_address,
};
use action_wire::Address;
use l1_shared::decimal_scaler::scale_usdc_w1;
use node115_staking::EpochSnapshot;
use DispatchError::Rejected;

/// Year and day, second and nanosecond, compared in this order.
pub type Time = (i32, u32, u32);

/// The USDC contract on Arbitrum, `0x453540` and `0x4554e0`.
pub const USDC: Address = [
    0xaf, 0x88, 0xd0, 0x65, 0xe7, 0x7c, 0x8c, 0xc2, 0x23, 0x93, 0x27, 0xc5, 0xed, 0xb3, 0xa4, 0x32,
    0x26, 0x8e, 0x58, 0x31,
];
/// `0x2c3f172`: 10,000,000 USD.
pub const MAX_UNITS: u64 = 10_000_000_000_000;
const MAX_TEXT: usize = 100;

/// The fields of the action that `0x2c3edb0` reads.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    pub destination: &'a str,
    pub amount: &'a str,
    pub time: u64,
}

/// What `0x2c3edb0` reads of the exchange and of the main DEX.
#[derive(Clone, Copy, Debug, Default)]
pub struct Gate {
    /// `+0x60` and `+0x28`.
    pub now: Time,
    pub height: u64,
    /// `+0x4294` and `+0x4228`. Withdrawals need both to be reached.
    pub open_time: Time,
    pub open_height: u64,
    /// `+0x10`. It only decides the flag of [`Refusal::NotOpen`].
    pub base_height: u64,
    /// `+0x37da` stops withdrawals unless `+0xd84` is set.
    pub latched: bool,
    pub latch_ignored: bool,
    /// Bridge2 `+0x1c8`, and the optional word at its start. That much stays in the bridge.
    pub bridge_balance: u64,
    pub bridge_reserve: Option<u64>,
    /// `bridge2_withdraw_fee` of the main DEX, `+0x4c0`.
    pub fee: u64,
}

/// What `0x2c3edb0` reads of the user.
#[derive(Clone, Copy, Debug, Default)]
pub struct Account {
    /// First word of the user row at `+0x968`, 0 without a row. `usdSend` uses it too.
    pub last_nonce: u64,
    /// Result of `0x446bdd0`.
    pub withdrawable: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// `0x79`. The flag tells whether the height is at least `+0x10` plus 5,000.
    NotOpen { overdue: bool },
    Other(DispatchError),
}

impl From<DispatchError> for Refusal {
    fn from(error: DispatchError) -> Self {
        Self::Other(error)
    }
}

/// The changes of an accepted withdrawal, in the order of the target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Withdrawal {
    /// Debited from the perpetual balance, and `accrue` (`0x2a8a8e0`) gets its negative.
    pub amount: u64,
    /// Amount less the fee. It leaves the DEX total at `+0x4a8` and the bridge balance, and
    /// it is the amount of the bridge request.
    pub net: u64,
    pub destination: Address,
    /// Word of the bridge request, and the new `last_nonce`.
    pub nonce: u64,
    pub fee: FeeShares,
}

/// A fee split by `0x4482950`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FeeShares {
    /// Credits by `0x4472ea0` to the signers of the validators, in the order of the keys.
    /// A share of 0 is credited too.
    pub validators: Vec<(Address, u64)>,
    /// The second amount of `0x4479590`, which is not called for 0.
    pub rest: i64,
}

impl FeeShares {
    /// `epoch` is the snapshot of the active epoch. Without one, or without stake, all of the
    /// fee is left. A fee above `i64::MAX` panics in #115 and gives `None` here.
    pub fn split(fee: u64, epoch: Option<&EpochSnapshot>) -> Option<Self> {
        let fee = i64::try_from(fee).ok()?;
        let mut rows: Vec<_> = epoch.into_iter().flat_map(|epoch| &epoch.entries).collect();
        rows.sort_by_key(|row| row.key);
        let total = rows.iter().fold(0u64, |sum, row| sum.saturating_add(row.stake));
        let mut rest = fee;
        let mut validators = Vec::new();
        for row in rows.into_iter().filter(|row| row.stake != 0) {
            // The casts round to even and truncate, as `0x4482da4..0x4482e2e` does.
            let share = (row.stake as f64 / total as f64 * fee as f64) as i64;
            rest = rest.saturating_sub(share);
            validators.push((row.signer, share as u64));
        }
        Some(Self { validators, rest })
    }
}

/// The nonce is available before the amount is parsed. Read the balance
/// only at the call to 0x446bdd0, after the fee check.
pub struct AccountReader<F> {
    pub last_nonce: u64,
    pub withdrawable: F,
}

/// All checks in the order of the target. `epoch` is as for [`FeeShares::split`].
pub fn check(
    request: &Request<'_>,
    gate: &Gate,
    account: &Account,
    epoch: Option<&EpochSnapshot>,
) -> Result<Withdrawal, Refusal> {
    let reader = AccountReader {
        last_nonce: account.last_nonce,
        withdrawable: || Ok(account.withdrawable),
    };
    let Ok(result) = check_with_balance::<std::convert::Infallible>(request, gate, reader, epoch);
    result
}

/// A balance read can fail independently of a withdrawal refusal. The outer
/// result carries that read error. Prior refusals never invoke the reader.
pub fn check_with_balance<E>(
    request: &Request<'_>,
    gate: &Gate,
    account: AccountReader<impl FnOnce() -> Result<u64, E>>,
    epoch: Option<&EpochSnapshot>,
) -> Result<Result<Withdrawal, Refusal>, E> {
    let (amount, destination, nonce) = match before_balance(request, gate, &account) {
        Ok(fields) => fields,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let account = Account {
        last_nonce: account.last_nonce,
        withdrawable: (account.withdrawable)()?,
    };
    if account.withdrawable < amount {
        return Ok(Err(Refusal::Other(Rejected(0x34))));
    }
    // The fee is below `MAX_UNITS` here.
    let fee = FeeShares::split(gate.fee, epoch).expect("the fee fits");
    Ok(Ok(Withdrawal { amount, net: amount - gate.fee, destination, nonce, fee }))
}

fn before_balance<F>(
    request: &Request<'_>,
    gate: &Gate,
    account: &AccountReader<F>,
) -> Result<(u64, Address, u64), Refusal> {
    let refuse = |tag| Err(Refusal::Other(Rejected(tag)));
    if request.destination.len() > MAX_TEXT || request.amount.len() > MAX_TEXT {
        return refuse(0x158);
    }
    if gate.now < gate.open_time || gate.height < gate.open_height {
        let overdue = gate.height >= gate.base_height.saturating_add(5_000);
        return Err(Refusal::NotOpen { overdue });
    }
    if gate.latched && !gate.latch_ignored {
        return refuse(0x28);
    }
    let Some(nonce) = request.time.checked_mul(1_000) else {
        return refuse(0xca);
    };
    if nonce <= account.last_nonce {
        return refuse(0x5d);
    }
    let amount = HandlerContext::decimal(request.amount)?;
    let amount = scale_usdc_w1(amount).map_err(Rejected)?;
    if amount == 0 {
        return refuse(0x31);
    }
    // #115 0x2c3f10e..0x2c3f15e: on a carry it reports (0x2c3f13c) and saturates
    // to u64::MAX (0x2c3f153) before the compare, so an overflow alone is no refusal.
    let needed = gate.bridge_reserve.unwrap_or(0).saturating_add(amount);
    if needed > gate.bridge_balance {
        return refuse(0x28);
    }
    if amount > MAX_UNITS {
        return refuse(0x29);
    }
    let destination = parse_address(request.destination)?;
    if destination == [0; 20] || destination == USDC {
        return refuse(0x3a);
    }
    // `0x4482830`, before any change.
    if amount <= gate.fee {
        return refuse(0x5f);
    }
    Ok((amount, destination, nonce))
}
