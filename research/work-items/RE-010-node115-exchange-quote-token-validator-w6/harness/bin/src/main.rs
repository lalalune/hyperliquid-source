#![forbid(unsafe_code)]

use base::*;
use std::collections::BTreeSet;
use std::hint::black_box;
use std::num::NonZeroU64;

#[inline(never)]
fn check_staking_req<A: Aux>(ex: &Exchange<A>, user: &User, kind: CheckKind) -> Result<(), Error> {
    if black_box(false) {
        panic!();
    }
    black_box((ex, user, kind));
    black_box(Ok(()))
}

#[inline(never)]
fn book_bbo_inner(asks: &[u8; 0x120 - 0xa8], bids: &HalfBook) -> [Option<NonZeroU64>; 2] {
    if black_box(false) {
        panic!();
    }
    black_box((asks, bids));
    black_box([NonZeroU64::new(1), NonZeroU64::new(1)])
}

#[inline(never)]
fn get_native_px<A: Aux>(spot: Option<Spot>, ex: &Exchange<A>) -> f64 {
    if black_box(false) {
        panic!();
    }
    black_box((spot, ex));
    black_box(1.0)
}

#[inline(never)]
fn register_spot_pair<A: Aux>(
    ex: &mut Exchange<A>,
    user: User,
    tokens: &[Token; 2],
    px: &Px16,
) -> Result<Spot, Error> {
    if black_box(false) {
        panic!();
    }
    black_box((ex, user, tokens, px));
    black_box(Ok(Spot(0)))
}

#[inline(never)]
fn filter_err_152(res: Result<Spot, Error>) -> Result<Spot, Error> {
    if black_box(false) {
        panic!();
    }
    black_box(res)
}

#[inline(always)]
fn quote_tokens_set(spot_meta: &SpotMeta, flag: bool) -> BTreeSet<Token> {
    (0..spot_meta.spot_infos.len())
        .filter_map(|i| spot_meta.quote_token_is_valid(i, flag))
        .collect()
}

#[inline(always)]
fn user_quote_tokens<A: Aux>(ex: &Exchange<A>, user: User) -> BTreeSet<Token> {
    quote_tokens_set(&ex.spot_clearinghouse.meta, ex.flag_b9a)
        .into_iter()
        .filter(|&t| check_deployer(ex, &user, t))
        .collect()
}

#[inline(never)]
pub fn validate_quote_token<A: Aux>(
    ex: &mut Exchange<A>,
    user: &User,
    token: Token,
    is_quote_token: bool,
) -> Result<(), Error> {
    let native_token = ex.spot_clearinghouse.native_token.ok_or(Error::V10a)?;
    let spot_meta = &ex.spot_clearinghouse.meta;
    let usdc_spot = spot_meta
        .token_info(token)
        .spots
        .iter()
        .copied()
        .find(|&spot| spot_meta.spot_info(spot).tokens[1] == Token::USDC)
        .ok_or_else(|| Error::Custom("quote token must have USDC pair"))?;

    let mut deployed_quote_tokens = user_quote_tokens(ex, *user);
    let already_quote = deployed_quote_tokens.remove(&token);
    if !deployed_quote_tokens.is_empty() {
        return Err(Error::Custom("can deploy at most one quote token"));
    }

    let kind = if already_quote {
        CheckKind::V4
    } else {
        CheckKind::V1
    };
    check_staking_req(ex, user, kind)?;

    let book = ex.spot_books.get(usdc_spot);
    let bbo = book_bbo_inner(&book.asks, &book.bids);
    for (is_bid, px_opt) in [(true, bbo[0]), (false, bbo[1])] {
        let msg = if px_opt.is_none() {
            "quote token has empty book side"
        } else {
            let px = ex.spot_clearinghouse.mark_px(usdc_spot, &ex.spot_books);
            let div = ex.spot_clearinghouse.meta.px_divisor(token);
            let diff = (px as f64) / (div as f64) - 1.0;
            let ok = if is_bid { diff <= 0.2 } else { diff >= -0.2 };
            if ok {
                continue;
            }
            "quote token price too far from 1"
        };
        return Err(Error::Custom(msg));
    }

    ex.spot_clearinghouse
        .meta
        .register_quote_token(token, &{ ex.time }, is_quote_token)?;

    if ex
        .spot_clearinghouse
        .meta
        .pair_spot(native_token, token)
        .is_none()
    {
        let native_usdc = ex.spot_clearinghouse.meta.usdc_spot(native_token);
        let native_px = get_native_px(native_usdc, ex);
        filter_err_152(register_spot_pair(
            ex,
            User::zero(),
            &[native_token, token],
            &f64_to_px16(native_px)?,
        ))?;
    }

    if let Some(sub) = ex.field_4038.lookup(&ex.spot_clearinghouse, token) {
        let Some(entry) = Field4038::compute_entry(
            sub.a,
            &ex.spot_clearinghouse.meta,
            sub.b,
            sub.f0,
            sub.f1,
        ) else {
            return Ok(());
        };
        let _ = ex.field_4038.map.insert(sub.a, entry);
    }

    Ok(())
}

fn pin_aux<A: Aux>() {
    black_box(
        validate_quote_token::<A> as fn(&mut Exchange<A>, &User, Token, bool) -> Result<(), Error>,
    );
    black_box(check_deployer::<A> as fn(&Exchange<A>, &User, Token) -> bool);
    black_box(check_staking_req::<A> as fn(&Exchange<A>, &User, CheckKind) -> Result<(), Error>);
    black_box(get_native_px::<A> as fn(Option<Spot>, &Exchange<A>) -> f64);
    black_box(
        register_spot_pair::<A>
            as fn(&mut Exchange<A>, User, &[Token; 2], &Px16) -> Result<Spot, Error>,
    );
}

fn main() {
    pin_aux::<NoopAuxA>();
    pin_aux::<NoopAuxB>();
    pin_aux::<LiveAux>();
    black_box(SpotMeta::px_divisor as fn(&SpotMeta, Token) -> u64);
    black_box(
        SpotMeta::register_quote_token as fn(&mut SpotMeta, Token, &Time, bool) -> Result<(), Error>,
    );
    black_box(SpotMeta::pair_spot as fn(&SpotMeta, Token, Token) -> Option<Spot>);
    black_box(SpotMeta::usdc_spot as fn(&SpotMeta, Token) -> Option<Spot>);
    black_box(SpotClearinghouse::mark_px as fn(&SpotClearinghouse, Spot, &Books) -> u64);
    black_box(Field4038::lookup as fn(&Field4038, &SpotClearinghouse, Token) -> Option<Sub420e860>);
    black_box(
        Field4038::compute_entry as fn(usize, &SpotMeta, u64, f64, f64) -> Option<Sub420e760>,
    );
    black_box(f64_to_px16 as fn(f64) -> Result<Px16, Error>);
    black_box(book_bbo_inner as fn(&[u8; 0x120 - 0xa8], &HalfBook) -> [Option<NonZeroU64>; 2]);
    black_box(filter_err_152 as fn(Result<Spot, Error>) -> Result<Spot, Error>);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn make_exchange<A: Aux>(aux: A, native_some: bool, has_usdc_pair: bool) -> Exchange<A> {
        let spots = if has_usdc_pair {
            vec![Spot(0)]
        } else {
            Vec::new()
        };
        let spot_infos = vec![SpotInfo {
            tokens: [Token(1), Token::USDC],
            pad: [0; 2],
        }];
        let token_infos = vec![
            TokenInfo {
                pad0: [0; 10],
                spots: Vec::new(),
                pad1: [0; 0x158 - 0x68],
            },
            TokenInfo {
                pad0: [0; 10],
                spots,
                pad1: [0; 0x158 - 0x68],
            },
        ];
        Exchange {
            pad0: [0; 0x60],
            time: Time {
                date: 1,
                secs: 2,
                frac: 3,
            },
            pad1: [0; 0x14],
            spot_clearinghouse: SpotClearinghouse {
                native_token: NativeTokenOpt {
                    is_some: native_some,
                    token: Token(1),
                },
                meta: SpotMeta {
                    spot_infos,
                    token_infos,
                },
            },
            pad_pre_aux: [0; 0x7c0 - 0xc0],
            aux,
            pad2: [0; 0xb9a - 0x7c0],
            flag_b9a: false,
            pad3: [0; 0x3ad8 - 0xb9b],
            spot_books: Books {
                books: vec![Book {
                    bids: HalfBook { data: [0; 21] },
                    asks: [0; 0x120 - 0xa8],
                }],
            },
            pad4: [0; 0x4038 - 0x3af0],
            field_4038: Field4038 {
                map: BTreeMap::new(),
            },
        }
    }

    #[test]
    fn missing_native_token_returns_v10a() {
        let mut ex = make_exchange(NoopAuxA, false, true);
        let res = validate_quote_token(&mut ex, &User([0u8; 20]), Token(1), true);
        assert!(matches!(res, Err(Error::V10a)));
    }

    #[test]
    fn missing_usdc_pair_returns_custom_error() {
        let mut ex = make_exchange(NoopAuxB, true, false);
        let res = validate_quote_token(&mut ex, &User([0u8; 20]), Token(1), true);
        assert!(matches!(
            res,
            Err(Error::Custom("quote token must have USDC pair"))
        ));
    }

    #[test]
    fn duplicate_quote_token_returns_custom_error() {
        let mut ex = make_exchange(LiveAux([0; 0xb70]), true, true);
        let res = validate_quote_token(&mut ex, &User([0u8; 20]), Token(1), true);
        assert!(matches!(
            res,
            Err(Error::Custom("can deploy at most one quote token"))
        ));
    }
}
