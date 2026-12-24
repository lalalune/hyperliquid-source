use i3925wb::gate::Limits;
use i3925wb::reach::{before, below};
use i3925wb::map::L1Map;
use i3925wb::parts::*;
use i3925wb::*;
use std::hint::black_box;
fn check_len(s: &String, max: usize) -> Result<&String, L1Err> {
    boundary0();
    if s.len() <= max { Ok(s) } else { Err(L1Err::NameTooLong) }
}
#[inline(never)]
fn boundary0() {}

/// Per-user row; only the nonce and the byte at +0x3e are used here.
#[repr(C)]
#[derive(Default)]
pub struct Row {
    pub nonce: u64,
    pub pad8: [u64; 6],
    pub pad38: [u8; 6],
    pub flag3e: bool,
}
#[repr(C)]
pub struct Withdraw {
    pub destination: String,
    pub amount: String,
    pub pad30: [u64; 4],
    pub time: u64,
}
fn zero() -> User {
    User([0; 20])
}
const USDC: User = User(*b"\xaf\x88\xd0\x65\xe7\x7c\x8c\xc2\x23\x93\x27\xc5\xed\xb3\xa4\x32\x26\x8e\x58\x31");
trait Gate {
    fn gate(&self, context: &Context) -> Result<(), L1Err>;
}
impl Gate for Limits {
    /// The error tells whether 5,000 blocks have passed since `start`.
    fn gate(&self, context: &Context) -> Result<(), L1Err> {
        let (now, height) = (context.time, context.height);
        if before(&now, &self.time) || below(height, self) {
            return Err(L1Err::TooEarly(height >= after(context.start, 5000)));
        }
        Ok(())
    }
}
fn counted<R>(ex: &mut State, f: impl FnOnce(&mut State) -> R) -> R {
    ex.context.depth.set(ex.context.depth.get().saturating_add(1));
    let r = f(ex);
    ex.context.depth.set(ex.context.depth.get().saturating_sub(1));
    r
}
#[inline(never)]
fn add_total(ex: &mut State, user: &User, delta: i64, kind: u32) {
    boundary();
    black_box((ex as *mut State as usize, user, delta, kind));
}
fn last_nonce(ex: &State, user: &User) -> u64 {
    let key = *user;
    ex.rows.get(&key).map_or(0, |row| row.nonce)
}
fn checked_amount(amount: &str, ex: &State) -> Result<u64, L1Err> {
    let amount = usd_units(&parse_decimal(amount)?)?;
    if amount == 0 {
        return Err(L1Err::ZeroWithdrawal);
    }
    let reserve = if ex.bridge.has_reserve { ex.bridge.reserve } else { 0 };
    if sat_add(reserve, amount) > ex.bridge.balance {
        return Err(L1Err::WithdrawalsPaused);
    }
    ex.dexs.dex(0);
    if amount > 10_000_000_000_000 {
        chain();
        return Err(L1Err::AboveLimit);
    }
    ex.dexs.dex(0);
    if amount >= 3_000_000_000_000 {
        chain();
    }
    Ok(amount)
}
fn execute(user: &User, destination: User, amount: &u64, nonce: u64, ex: &mut State) -> Result<(), L1Err> {
    let amount = *amount;
    if destination == zero() || destination == USDC {
        return Err(L1Err::ForbiddenDestination);
    }
    let dex = ex.dexs.dex_mut(0);
    let (validators, fees) = (&ex.validators, &mut ex.fees);
    let net = dex.withdraw(*user, amount, validators, fees)?;
    ex.bridge.request(user, &destination, net, nonce);
    let row = ex.rows.row(user);
    row.nonce = nonce;
    row.flag3e = false;
    add_total(ex, user, -(amount as i64), 0);
    Ok(())
}
fn process(user: &User, req: &Withdraw, ex: &mut State) -> Result<(), L1Err> {
    let (destination, time) = (req.destination.as_str(), req.time);
    ex.limits.gate(&ex.context)?;
    if ex.paused && !ex.paused_override {
        return Err(L1Err::WithdrawalsPaused);
    }
    let Some(nonce) = time.checked_mul(1000) else { return Err(L1Err::NonceOverflow) };
    if nonce <= last_nonce(ex, user) {
        return Err(L1Err::NonceTooLow);
    }
    let amount = checked_amount(&req.amount, ex)?;
    let Ok(destination) = parse_user(destination) else { return Err(L1Err::BadDestination) };
    execute(user, destination, &amount, nonce, ex)
}
#[inline(never)]
fn withdraw(user: &User, req: &Withdraw, ex: &mut State) -> Result<(), L1Err> {
    counted(ex, |ex| {
        check_len(&req.destination, 100)?;
        check_len(&req.amount, 100)?;
        process(user, req, ex)
    })
}

/// Harness only: a second caller keeps the handler and its callees internal.
#[inline(never)]
pub fn other(user: &User, x: [u64; 6], req: &Withdraw, ex: &mut State) -> usize {
    add_total(ex, user, x[0] as i64, x[1] as u32);
    let a = withdraw(user, req, ex);
    let b = withdraw(&User([black_box(1); 20]), req, ex);
    ex.rows.row(&User([black_box(2); 20])).nonce = x[2];
    ex.rows.row(&User([black_box(3); 20])).nonce = ex.rows.get(&User([black_box(4); 20])).map_or(1, |r| r.nonce);
    black_box(ex.rows.get(&User([black_box(5); 20])).is_some());
    a.is_ok() as usize + b.is_ok() as usize
}
