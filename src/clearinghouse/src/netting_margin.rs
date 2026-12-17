//! Two-sided pre-settlement margin check, node #115 0x4486790.
//! All objects are constructed locally. The projection at +0x60 stands
//! for the account queries, whose internal storage is outside this caller.
use crate::oracle_notional::OracleRow;
use crate::position_risk::{evaluate_margin_test, MarginTestInput, MarginTestOutcome};

pub type Address = [u8; 20];

#[repr(C)]
pub struct Order {
    pub prefix: [u64; 31],
    pub user: Address,
    pub tail: [u8; 20],
}

#[repr(C)]
pub struct Candidate {
    pub orders: [Order; 2],
    pub price: u64,
    pub asset: u64,
    pub quantity: u64,
    pub product: u64,
    pub tail: [u64; 3],
}

#[repr(C)]
pub struct State<'a> {
    pub prefix: [u64; 12],
    pub accounts: &'a dyn AccountProjection,
    pub unknown: [u64; 27],
    pub rows: Vec<OracleRow>,
}

/// Seven borrowed inputs passed to both invocations of 0x469b990.
#[repr(C)]
pub struct Check<'a> {
    pub users: &'a [Address; 2],
    pub state: &'a State<'a>,
    pub asset: &'a u64,
    pub quantity: &'a u64,
    pub price: &'a u64,
    pub mark: &'a i64,
    pub candidate: &'a &'a Candidate,
}

/// Account totals and the result of applying the fill to a position copy.
/// The caller supplies the signed change and overrides unit and delta
/// with its own mark and signed quantity before testing the projection.
pub trait AccountProjection {
    fn project(&self, check: &Check<'_>, side: u32, delta: i64) -> MarginTestInput;
}

#[inline(never)]
fn check_side(check: &Check<'_>, side: u32) -> Option<bool> {
    let size = i64::try_from(*check.quantity).unwrap();
    let delta = if side == 0 { size } else { -size };
    let input = MarginTestInput {
        unit: *check.mark,
        delta,
        ..check.state.accounts.project(check, side, delta)
    };
    match evaluate_margin_test(input).unwrap() {
        MarginTestOutcome::Rejected => None,
        MarginTestOutcome::Pass => Some(true),
        MarginTestOutcome::Fail => Some(false),
    }
}

fn users(c: &Candidate) -> [Address; 2] {
    c.orders.each_ref().map(|order| order.user)
}

fn mark(s: &State<'_>, asset: u64) -> i64 {
    let rows = &s.rows[..];
    rows[(asset % 10_000) as usize].mark
}

/// Both sides run in order even when the first is rejected. Out-of-range
/// oracle rows panic before either projection.
pub fn pair(s: &State<'_>, c: &Candidate) -> [bool; 2] {
    let asset = c.asset;
    let price = c.price;
    let quantity = c.quantity;
    let users = users(c);
    let mark = mark(s, asset);
    let check = Check {
        users: &users,
        state: s,
        asset: &asset,
        quantity: &quantity,
        price: &price,
        mark: &mark,
        candidate: &c,
    };
    [check_side(&check, 0), check_side(&check, 1)].map(|outcome| outcome.unwrap_or(false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    struct Accounts(RefCell<Vec<(Address, i64)>>);

    impl AccountProjection for Accounts {
        fn project(&self, check: &Check<'_>, side: u32, delta: i64) -> MarginTestInput {
            let user = check.users[side as usize];
            self.0.borrow_mut().push((user, delta));
            assert_eq!(check.candidate.asset, 10_001);
            assert_eq!((*check.asset, *check.price, *check.mark), (10_001, 12, 10));
            MarginTestInput {
                route_a: 0,
                route_b: 0,
                account_acc: 0,
                eval_tag: if user[0] == 2 { 2 } else { 0 },
                extra: 0,
                unit: *check.mark,
                delta,
                third: 1,
                second: 0,
            }
        }
    }

    fn state(accounts: &Accounts) -> State<'_> {
        State {
            prefix: [0; 12],
            accounts,
            unknown: [0; 27],
            rows: [0, 10]
                .map(|mark| OracleRow {
                    prefix: [0; 4],
                    mark,
                    suffix: [0; 7],
                })
                .into(),
        }
    }

    fn candidate(ids: [u8; 2], quantity: u64) -> Candidate {
        Candidate {
            orders: ids.map(|id| Order {
                prefix: [0; 31],
                user: [id; 20],
                tail: [0; 20],
            }),
            price: 12,
            asset: 10_001,
            quantity,
            product: 12 * quantity,
            tail: [0; 3],
        }
    }

    #[test]
    fn native_offsets() {
        use std::mem::{offset_of, size_of};
        assert_eq!(size_of::<Order>(), 0x120);
        assert_eq!(offset_of!(Order, user), 0xf8);
        assert_eq!(size_of::<Candidate>(), 0x278);
        assert_eq!(offset_of!(Candidate, price), 0x240);
        assert_eq!(offset_of!(Candidate, asset), 0x248);
        assert_eq!(offset_of!(Candidate, quantity), 0x250);
        assert_eq!(offset_of!(State, accounts), 0x60);
        assert_eq!(offset_of!(State, rows), 0x148);
        assert_eq!(size_of::<Check>(), 56);
    }

    #[test]
    fn rejection_does_not_skip_second_side() {
        let accounts = Accounts::default();
        assert_eq!(
            pair(&state(&accounts), &candidate([2, 1], 10)),
            [false, true]
        );
        assert_eq!(*accounts.0.borrow(), [([2; 20], 10), ([1; 20], -10)]);
    }

    #[test]
    fn mark_times_change_at_negative_floor() {
        let accounts = Accounts::default();
        let s = state(&accounts);
        assert_eq!(pair(&s, &candidate([0, 1], 10)), [true, true]);
        assert_eq!(pair(&s, &candidate([0, 1], 11)), [true, false]);
        assert_eq!(pair(&s, &candidate([2, 2], 0)), [false, false]);
    }

    #[test]
    fn absent_price_stops_before_projection() {
        let accounts = Accounts::default();
        let mut s = state(&accounts);
        s.rows.truncate(1);
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| pair(
                &s,
                &candidate([0, 1], 1)
            )))
            .is_err()
        );
        assert!(accounts.0.borrow().is_empty());
    }
}
