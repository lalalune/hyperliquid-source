//! Registration of a spot pair. One function per state layout.
use crate::err::L1Error;
use crate::qtys::Px;
use crate::spot_meta::SpotMeta;
use crate::state::{add_book, admit, token_name, Admission, Event, Request, StateA, StateB, User};
use std::hint::black_box;

/// The size test vanishes once `T` is known; it only keeps rustc's MIR inliner away, so that LLVM inlines the helper.
macro_rules! fat {
    ($t:ty) => { if std::mem::size_of::<$t>() > 1 << 20 { std::process::abort(); } };
}

/// The deployer of a token is the expected one (both may be absent).
fn is_deployer<T>(deployer: &Option<User>, expected: &Option<User>, _t: T) -> bool {
    fat!(T);
    match expected {
        None => deployer.is_none(),
        Some(user) => matches!(deployer, Some(deployer) if deployer == user),
    }
}

fn not<T>(x: bool, _t: T) -> bool {
    fat!(T);
    !x
}

/// Decimals of the price of a pair: wei decimals of the quote token less size decimals of the base token.
fn px_decimals<T>(meta: &SpotMeta, tokens: &[usize; 2], _t: T) -> u8 {
    fat!(T);
    let wei = meta.token(tokens[1]).wei_decimals;
    let sz = meta.token(tokens[0]).sz_decimals;
    wei - sz
}

/// A price of zero units is an error.
fn nonzero<T>(px: Result<u64, L1Error>, _t: T) -> Result<u64, L1Error> {
    fat!(T);
    match px {
        Ok(px) => (px != 0).then_some(px).ok_or(L1Error::BadPx),
        Err(error) => Err(error),
    }
}

macro_rules! register {
    ($name:ident, $charge:ident, $call:ident, $state:ty) => {
        /// Takes the cost of the admission from the user, closes the auction and reports the payment.
        fn $charge(state: &mut $state, user: &User, admission: Option<Admission>) -> Result<(), L1Error> {
            if let Some(admission) = admission {
                let hash = state.context.hash(state.kind);
                let Admission { cost, token, reserved } = admission;
                let auction = state.auction.as_mut();
                if !state.ledger.hold(*user, token, cost) {
                    return Err(L1Error::NoBalance);
                }
                if let Some(auction) = auction.filter(|_| !reserved) {
                    auction.paid = Some(cost);
                }
                state.ledger.apply(*user, token, 1, cost, 0);
                let fee = state.ledger.fees.entry(token).or_default();
                *fee = *fee + cost;
                let users = vec![*user];
                state.sink.send(users, state.context.time, &hash, Event::Deposit { token: token_name(token, &state.ledger.meta), amount: state.ledger.meta.units(token, cost.0) });
            }
            Ok(())
        }

        #[inline(never)]
        fn $name(state: &mut $state, user: &User, tokens: &[usize; 2], px: &Px) -> Result<usize, L1Error> {
            let base = tokens[0];
            let admission = if !state.ledger.meta.token(base).pairs.is_empty() {
                Some(admit(&*state, &Request { user: *user, limit: None, flags: [false; 2], auction: state.auction.as_ref() })?)
            } else {
                let deployer = if state.validators.is_active(user) || *user == User::default() { None } else { Some(*user) };
                if not(is_deployer(&state.ledger.meta.token(base).deployer, &deployer, 0u8), 0u8) {
                    return Err(L1Error::NotDeployer);
                }
                None
            };
            let pair = state.ledger.meta.register(state.context.time, *tokens)?;
            let decimals = px_decimals(&state.ledger.meta, &state.ledger.meta.pairs[pair].tokens, 0u8);
            let px = match nonzero(px.to_units(1, decimals), 0u8) {
                Err(_error) => {
                    state.ledger.meta.pairs.pop();
                    state.ledger.meta.token_mut(base).pairs.pop();
                    return Err(L1Error::BadPx);
                }
                Ok(px) => px,
            };
            add_book(&mut state.books, pair, px);
            $charge(state, user, admission)?;
            Ok(pair)
        }

        /// Direct caller in the same unit: the function stays private, as in the node.
        #[inline(never)]
        pub fn $call(state: &mut $state, user: &User, tokens: &[usize; 2], px: &Px) -> Result<usize, L1Error> {
            $name(state, user, tokens, px)
        }
    };
}
register!(register_a, charge_a, call_a, StateA);
register!(register_b, charge_b, call_b, StateB);

#[inline(never)]
pub fn keep() {
    black_box(call_a as fn(&mut StateA, &User, &[usize; 2], &Px) -> _);
    black_box(call_b as fn(&mut StateB, &User, &[usize; 2], &Px) -> _);
}
