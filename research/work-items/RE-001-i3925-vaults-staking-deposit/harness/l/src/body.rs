use i3925sb::map::L1Map;
use i3925sb::spot::*;
use i3925sb::*;
use std::hint::black_box;

#[derive(Default)]
pub struct Stake {
    pub amount: u64,
    pub lock: Option<Time>,
}

/// Staking state at +0xd88; the per-user deposits are at +0x228 of it.
#[repr(C)]
pub struct Staking {
    pub pad: [u64; 0x228 / 8],
    pub stakes: L1Map<User, Stake>,
}
#[inline(never)]
fn event_hash(kind: u8, b: u64, a: u64, index: u64) -> [u64; 4] {
    boundary();
    black_box(index);
    black_box((kind, b, a));
    black_box([0; 4])
}
#[inline(never)]
fn apply_delta(spot: &mut Spot, mut user: User, token: usize, kind: u32, amount: u64, px: u64) {
    boundary();
    black_box(&mut user);
    black_box((spot as *mut _ as usize, token, kind, amount, px));
}
fn context_hash(context: &Context, kind: u8) -> [u64; 4] {
    if context.tag == 1 { event_hash(kind, context.b, context.a, 0) } else { [0; 4] }
}
fn counted<R>(ex: &mut State, f: impl FnOnce(&mut State) -> R) -> R {
    ex.context.depth.set(ex.context.depth.get().saturating_add(1));
    let r = f(ex);
    ex.context.depth.set(ex.context.depth.get().saturating_sub(1));
    r
}
impl Staking {
    fn credit(&mut self, now: Time, user: User, amount: u64) -> Result<(), L1Err> {
        let stake = self.stakes.entry(user).or_default();
        if stake.lock.is_some_and(|until| now < until) {
            return Err(L1Err::StakeLocked);
        }
        stake.lock = None;
        let Some(sum) = stake.amount.checked_add(amount) else { return Err(L1Err::Overflow) };
        stake.amount = sum;
        Ok(())
    }
}
fn transfer(user: &User, amount: u64, ex: &mut State) -> Result<Moved, L1Err> {
        let token = ex.spot.staking_token().map_or(Err(L1Err::NoStakingToken), Ok)?;
        if amount == 0 {
            return Err(L1Err::ZeroAmount);
        }
        if !ex.spot.hold_fits(*user, token, amount) {
            return Err(L1Err::InsufficientBalance);
        }
        let now = ex.context.time;
        ex.staking.credit(now, *user, amount)?;
        if !ex.spot.try_hold(*user, token, amount) {
            return Err(L1Err::InsufficientBalance);
        }
        let px = ex.spot.token_px(token, &ex.books);
        apply_delta(&mut ex.spot, *user, token, 1, amount, px);
        ex.sink.send(
            vec![*user],
            &{ ex.context.time },
            &context_hash(&ex.context, ex.kind),
            Event::StakingTransfer { token: token_name(token, &ex.spot.meta), amount: ex.spot.meta.units(token, amount), is_deposit: true },
        );
        Ok(moved(token))
}

/// Harness only: a direct caller keeps the handler internal, other arguments keep the callee signatures.
#[inline(never)]
pub fn other(user: &User, x: [u64; 6], ex: &mut State) -> usize {
    apply_delta(&mut ex.spot, *user, x[0] as usize, x[1] as u32, x[2], x[3]);
    black_box(event_hash(x[4] as u8, x[1], x[2], x[5]));
    let a = staking_deposit(user, x[0], ex);
    let b = staking_deposit(&User([black_box(1); 20]), x[1], ex);
    ex.staking.stakes.entry(User([black_box(2); 20])).or_default().amount = x[1];
    ex.staking.stakes.entry(User([black_box(3); 20])).or_default().amount = x[2];
    a.is_ok() as usize + b.is_ok() as usize
}
