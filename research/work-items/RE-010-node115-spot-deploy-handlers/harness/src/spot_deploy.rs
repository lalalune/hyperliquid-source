//! Handler of the spot deploy actions.
use crate::fat;
use crate::state::*;
use lower::{label_rule, parse_share, validate_genesis, Kind, L1Error, Mode, User};
use std::hint::black_box;
/// Limit of a text or list length.
fn bounded<T: Length>(text: &T, limit: usize) -> R<&T> { if text.length() > limit { return Err(L1Error::TextTooLong); } Ok(text) }
/// Whether accounts of the signer's kind may deploy at present.
fn kind_is_open<const P: usize>(state: &State<P>, user: &User) -> bool {
    let row = user_state(state, user);
    (row.kind == Kind::K4 && state.policy == Policy::P1) || (row.kind != Kind::K4 && (state.allow_portfolio || matches!(row.kind, Kind::K0 | Kind::K1 | Kind::K2)))
}
fn check_signer<const P: usize, T>(state: &mut State<P>, user: &User, action: &Action, _t: T) -> R<()> {
    fat!(T);
    let own = *user;
    if state.halted { return Err(L1Error::Halted); }
    check_deployer(state, user, action)?;
    if !kind_is_open(state, &own) { return Err(L1Error::NotEnabled); }
    check_class(state, action)?;
    Ok(())
}
#[inline(never)]
pub fn spot_deploy<const P: usize>(action: &Action, user: &User, state: &mut State<P>) -> R<Reply> {
    check_signer(state, user, action, 0u8)?;
    let mode = state.mode;
    match action {
        Action::A0(spec) => { Ok(Reply::Token(register_token(state, user, spec_guard(spec.clone())?, 100_000, None, None)?)) }
        Action::A1(Register { spec, full_name, max_gas }) => Ok(Reply::Token(register_token2(state, user, spec, *max_gas, full_name.as_ref())?)),
        Action::A2(UserGenesis { users, existing, blacklist, token }) => { let token = *token; let genesis = validate_genesis(&state.ledger, token)?;
            if let Some(_) = blacklist { if is_last(&state.mode) { return Err(L1Error::NotAllowedNow); } }
            let users = bounded(users, 10_000)?;
            let existing = bounded(existing, 10_000)?;
            user_genesis(state, user, genesis, users, existing, blacklist.as_ref().map(|b| bounded(b, 10_000)).transpose()?)?;
            Ok(Reply::Done) }
        Action::A3(Genesis { max_supply, token, no_hyperliquidity }) => { let token = *token; let no_hyperliquidity = *no_hyperliquidity; let checked = validate_genesis(&state.ledger, token)?;
            genesis(state, mode, checked, bounded(max_supply, 100)?, no_hyperliquidity)?;
            Ok(Reply::Done) }
        Action::A4(tokens) => Ok(Reply::Spot(register_spot(state, user, tokens)?)),
        Action::A5(Hyperliquidity { seeded, start_px, order_sz, spot, n_orders }) => { let spot = *spot; let n_orders = *n_orders; let seeded = *seeded; let spot = state.spot_meta.check_spot(wire(spot)?)?;
            short_text(start_px, 0u8)?;
            short_text(order_sz, 0u8)?;
            let n_orders = wire(n_orders)?;
            let seeded = wire_opt(seeded, 0u8)?.unwrap_or(0);
            register_hyperliquidity(state, user, spot, start_px, order_sz, n_orders, seeded)?;
            fee_sweep(state, 1);
            Ok(Reply::Done) }
        Action::A6(EvmContract { token, address, evm_extra_wei_decimals }) => { let token = *token; let decimals = *evm_extra_wei_decimals; evm_ready(state, mode, 0u8)?;
            register_contract(state, state.spot_meta.check_token(token)?, address, decimals)?;
            Ok(Reply::Done) }
        Action::A7(Named { name, token }) => { let token = *token; set_full_name(state, state.spot_meta.check_token(token)?, bounded(name, 100)?.clone())?;
            Ok(Reply::Done) }
        Action::A8(Annotated { annotation, token }) => { let token = *token; set_annotation(state, state.spot_meta.check_token(token)?, annotation.clone())?;
            Ok(Reply::Done) }
        Action::A9(Named { name, token }) => { let token = *token; set_fee_share(state, state.spot_meta.check_token(token)?, parse_share(bounded(name, 100)?)?)?;
            Ok(Reply::Done) }
        Action::A10(label) => { let label = bounded(label, 100)?.clone();
            if let Err(e) = label_rule(&label) { return Err(L1Error::Label(label_error(e))); }
            set_label(state, user, label)?;
            Ok(Reply::Done) }
        Action::A11(token) => { let token = *token; enable_freeze(state, token)?;
            Ok(Reply::Done) }
        Action::A12(Freeze { token, address, flag }) => { let token = *token; let flag = *flag; freeze_user(state, state.spot_meta.check_token(token)?, address, flag)?;
            Ok(Reply::Done) }
        Action::A13(token) => { let token = *token; revoke_freeze(state, state.spot_meta.check_token(token)?)?;
            Ok(Reply::Done) }
        Action::A14(token) => { let token = *token; enable_quote(state, user, state.spot_meta.check_token(token)?, false)?;
            Ok(Reply::Done) }
        Action::A15(token) => { let token = *token; enable_aligned(state, state.spot_meta.check_token(token)?)?;
            Ok(Reply::Done) }
    }
}
#[inline(never)]
pub fn anchor() {
    keep_all::<{ 0x968 - 0x7ba }>();
    keep_all::<{ 0x14d8 - 0x7ba }>();
    black_box(spec_guard as fn(_) -> _);
    black_box(spot_deploy as fn(_, _, &mut ShortState) -> _);
    black_box(spot_deploy as fn(_, _, &mut LongState) -> _);
}
