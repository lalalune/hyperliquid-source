//! Rebuild of node #115 0x55cee20 and 0x55cf140: may this user act on the token of a spot deploy action? MIT.
#![allow(dead_code)]
use base::*;
use err::L1Err;
use std::cell::Cell;
use std::hint::black_box;
mod err;
#[path = "l1/src/spot_meta.rs"]
mod spot_meta;
#[cfg(not(test))]
#[global_allocator]
static ALLOC: base::Jemalloc = base::Jemalloc;

/// The two functions differ only in the offset of the staking state. The `Cell` stands for some interior
/// mutability: the node reads the vector lengths again after each call.
#[repr(C)]
pub struct State<const N: usize> {
    pad: [u64; 18],
    meta: Meta,
    rest: Cell<[u64; N]>,
    staking: Staking,
}

#[repr(C)]
pub struct At08 {
    token: usize,
}
#[repr(C)]
pub struct At20 {
    a: [u64; 3],
    token: usize,
}
#[repr(C)]
pub struct At48 {
    a: [u64; 8],
    pair: usize,
}
#[repr(C)]
pub struct At50 {
    a: [u64; 9],
    token: usize,
}
#[repr(C)]
pub struct At60 {
    name: String,
    a: [u64; 9],
    token: usize,
}
/// Sixteen variants by tag; the structs only place the word that the check reads.
pub enum Action {
    A0,
    A1,
    A2(At50),
    A3(At20),
    A4,
    A5(At48),
    A6(At08),
    A7(At20),
    A8(At60),
    A9(At20),
    A10,
    A11(At08),
    A12(At08),
    A13(At08),
    A14(At08),
    A15(At08),
}

#[inline(never)]
pub fn check_deployer<const N: usize>(state: &State<N>, user: &User, action: &Action) -> Result<(), L1Err> {
    let meta = &state.meta;
    let tokens = match action {
        Action::A0 | Action::A1 | Action::A4 => return Ok(()),
        Action::A10 => {
            if (0..meta.tokens.len()).any(|i| spot_meta::token(meta, i).deployer == Some(*user)) {
                return Ok(());
            }
            return Err(L1Err::Static("deployer has not deployed a spot token"));
        }
        Action::A5(At48 { pair, .. }) => {
            let pair = pair::known(meta, pair::parse(*pair)?)?;
            vec![spot_meta::spot(meta, pair).base]
        }
        Action::A2(At50 { token, .. })
        | Action::A3(At20 { token, .. })
        | Action::A7(At20 { token, .. })
        | Action::A9(At20 { token, .. })
        | Action::A8(At60 { token, .. })
        | Action::A6(At08 { token })
        | Action::A11(At08 { token })
        | Action::A12(At08 { token })
        | Action::A13(At08 { token })
        | Action::A14(At08 { token })
        | Action::A15(At08 { token }) => {
            let token = *token;
            vec![known_token(meta, token)?]
        }
    };
    for token in tokens {
        let expected = if is_active_validator(&state.staking, user) || *user == zero() { None } else { Some(*user) };
        if spot_meta::token(meta, token).deployer != expected {
            return Err(L1Err::Eef);
        }
    }
    Ok(())
}

#[inline]
fn known_token(meta: &Meta, token: usize) -> Result<usize, L1Err> {
    if token >= meta.tokens.len() {
        return Err(L1Err::UnknownTokenId);
    }
    Ok(token)
}

/// In a module of their own, these are compiled in another codegen unit and inlined at link time.
mod pair {
    use crate::*;
    pub fn parse(pair: usize) -> Result<usize, L1Err> {
        if pair < i64::MAX as usize / 10 { Ok(pair) } else { Err(L1Err::E154(pair)) }
    }
    pub fn known(meta: &Meta, pair: usize) -> Result<usize, L1Err> {
        if pair > 9_999 || pair >= meta.spots.len() {
            return Err(L1Err::E66(pair));
        }
        Ok(pair)
    }
}

/// Another rare allocation with a different layout, so that the shared allocation helper keeps its arguments.
#[cold]
#[inline(never)]
fn slow() {
    black_box(0u8);
}
#[inline(never)]
pub fn other(hit: bool, n: [u8; 20]) -> Vec<[u8; 20]> {
    if hit {
        slow();
        return vec![n];
    }
    Vec::new()
}

fn main() {
    black_box(other as fn(bool, [u8; 20]) -> Vec<[u8; 20]>);
    black_box(check_deployer::<2359> as fn(&State<2359>, &User, &Action) -> Result<(), L1Err>);
    black_box(check_deployer::<1993> as fn(&State<1993>, &User, &Action) -> Result<(), L1Err>);
    black_box(err::drop_err_aux as fn(L1Err));
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: User = [7; 20];
    const B: User = [8; 20];

    /// Token 0 has no deployer, token 1 belongs to A. Pair 0 has base token 1.
    fn state(validator: bool) -> State<4> {
        let token = |deployer| Token { pre: [0; 40], tail: [0; 2], deployer, end: 0 };
        let meta = Meta { spots: vec![Spot { base: 1, quote: 0, rest: [0; 2] }], tokens: vec![token(None), token(Some(A))] };
        State { pad: [0; 18], meta, rest: Cell::new([0; 4]), staking: Staking(validator as u64) }
    }
    fn on(token: usize) -> [Action; 11] {
        let (a3, a9) = ([0; 3], [0; 9]);
        [
            Action::A2(At50 { a: a9, token }),
            Action::A3(At20 { a: a3, token }),
            Action::A6(At08 { token }),
            Action::A7(At20 { a: a3, token }),
            Action::A8(At60 { name: String::new(), a: a9, token }),
            Action::A9(At20 { a: a3, token }),
            Action::A11(At08 { token }),
            Action::A12(At08 { token }),
            Action::A13(At08 { token }),
            Action::A14(At08 { token }),
            Action::A15(At08 { token }),
        ]
    }

    #[test]
    fn token_actions_need_the_deployer() {
        let s = state(false);
        for a in on(1) {
            assert!(check_deployer(&s, &A, &a).is_ok());
            assert!(matches!(check_deployer(&s, &B, &a), Err(L1Err::Eef)));
        }
        for a in on(2) {
            assert!(matches!(check_deployer(&s, &A, &a), Err(L1Err::UnknownTokenId)));
        }
    }
    #[test]
    fn validators_and_the_zero_address_act_on_tokens_without_deployer() {
        for a in on(0) {
            assert!(check_deployer(&state(true), &A, &a).is_ok());
            assert!(check_deployer(&state(false), &[0; 20], &a).is_ok());
            assert!(matches!(check_deployer(&state(false), &A, &a), Err(L1Err::Eef)));
        }
        // An active validator is refused even for its own token.
        assert!(matches!(check_deployer(&state(true), &A, &on(1)[0]), Err(L1Err::Eef)));
    }
    #[test]
    fn pair_action_checks_the_base_token() {
        let (s, act) = (state(false), |pair| Action::A5(At48 { a: [0; 8], pair }));
        assert!(check_deployer(&s, &A, &act(0)).is_ok());
        assert!(matches!(check_deployer(&s, &B, &act(0)), Err(L1Err::Eef)));
        assert!(matches!(check_deployer(&s, &A, &act(1)), Err(L1Err::E66(1))));
        let limit = i64::MAX as usize / 10;
        assert!(matches!(check_deployer(&s, &A, &act(limit - 1)), Err(L1Err::E66(_))));
        assert!(matches!(check_deployer(&s, &A, &act(limit)), Err(L1Err::E154(_))));
    }
    #[test]
    fn variant_10_needs_any_deployed_token() {
        assert!(check_deployer(&state(false), &A, &Action::A10).is_ok());
        assert!(matches!(check_deployer(&state(false), &B, &Action::A10), Err(L1Err::Static(m)) if m.len() == 38));
    }
    #[test]
    fn variants_0_1_and_4_are_not_checked() {
        for a in [Action::A0, Action::A1, Action::A4] {
            assert!(check_deployer(&state(false), &B, &a).is_ok());
        }
    }
}
