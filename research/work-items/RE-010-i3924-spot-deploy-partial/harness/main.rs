use std::hint::black_box;
use ext::*;
#[global_allocator]
static GA: Je = Je;
#[repr(u8)]
pub enum Success {
    A0([u128; 7]) = 0,
    A1 = 1, A2 = 2, A3 = 3, A4 = 4, A5 = 5, A6 = 6, A7 = 7, A8(u64) = 8, A9(u64) = 9, A10 = 10, A11 = 11, A12 = 12, A13 = 13,
    Unit = 14,
}
pub type Out = Result<Success, ActionError>;
pub type Check = Result<(), ActionError>;
pub struct UString(pub String);
pub struct TokenSpec { pub name: UString, pub sz_decimals: u8, pub wei_decimals: u8 }
pub struct VSpec { pub name: String, pub sz: u8, pub wei: u8 }
pub struct Annotation { pub category: UString, pub description: UString, pub display_name: Option<UString>, pub keywords: Vec<UString> }
impl Clone for Annotation {
    #[inline(never)]
    fn clone(&self) -> Self { black_box(self); black_box(Annotation { category: UString(String::new()), description: UString(String::new()), display_name: None, keywords: Vec::new() }) }
}
pub struct SideMap(pub [u64; 2]);
pub enum SpotDeployAction {
    RegisterToken(TokenSpec),
    RegisterToken2 { spec: TokenSpec, max_gas: u64, full_name: Option<UString> },
    UserGenesis { token: u64, user_and_wei: Vec<(User, UString)>, existing_token_and_wei: Vec<(u64, UString)>, blacklist_users: Option<Vec<(User, bool)>> },
    Genesis { token: u64, max_supply: UString, no_hyperliquidity: bool },
    RegisterSpot { tokens: SideMap },
    RegisterHyperliquidity { spot: u64, start_px: UString, order_sz: UString, n_orders: u64, n_seeded_levels: Option<u64> },
    RequestEvmContract { token: u64, address: [u8; 20], evm_extra_wei_decimals: i8 },
    SetFullName { token: u64, full_name: UString },
    SetTokenAnnotation { token: u64, annotation: Annotation },
    SetDeployerTradingFeeShare { token: u64, share: UString },
    SetDeployerLabel { label: UString },
    EnableFreezePrivilege { token: u64 },
    FreezeUser { token: u64, user: User, freeze: bool },
    RevokeFreezePrivilege { token: u64 },
    EnableQuoteToken { token: u64 },
    DisableQuoteToken { token: u64 },
}
pub struct Users(std::collections::HashMap<User, Info>);
impl Users {
    #[inline(never)]
    fn get(&self, u: &User) -> Option<&Info> { self.0.get(u) }
}
#[repr(C)]
pub struct Exchange {
    pad0: [u8; 0x80], meta: Meta, pad1: [u8; 0x10], spots_len: u64, pad2: [u8; 0x10], tokens_len: u64,
    pad3: [u8; 0x7b8 - 0xc0], allow4: Option<bool>, allow_hi: bool, pad4: [u8; 0x968 - 0x7ba], users: Users,
    pad5: [u8; 0xb9a - 0x968 - 48], mode: u8, pad6: [u8; 0x37d9 - 0xb9b], evm_flag: bool, pad7: [u8; 0x42ac - 0x37da],
    halted: bool, rest: [u8; 0x100],
}
macro_rules! stub { ($name:ident ( $($a:ident : $t:ty),* ) -> $r:ty = $v:expr) => {
    #[inline(never)] fn $name($($a: $t),*) -> $r { black_box(stringify!($name)); black_box(($($a,)*)); black_box($v) } } }
stub!(pre1(ex: &mut Exchange, u: &User, a: &SpotDeployAction) -> Check = Ok(()));
stub!(pre2(ex: &mut Exchange, a: &SpotDeployAction) -> Check = Ok(()));
stub!(check_spec(s: TokenSpec) -> Result<VSpec, ActionError> = Ok(VSpec { name: String::new(), sz: 0, wei: 0 }));
stub!(register_token(ex: &mut Exchange, u: &User, s: VSpec, gas: u64, n: Option<u64>, f: Option<&UString>) -> Result<u64, ActionError> = Ok(1));
stub!(register_token2(ex: &mut Exchange, u: &User, s: &TokenSpec, gas: u64, f: Option<&UString>) -> Result<u64, ActionError> = Ok(1));
stub!(user_genesis(ex: &mut Exchange, u: &User, t: u64, uw: &[(User, UString)], ew: &[(u64, UString)], bl: Option<&Vec<(User, bool)>>) -> Check = Ok(()));
stub!(genesis(ex: &mut Exchange, mode: u8, t: u64, ms: &str, nh: bool) -> Check = Ok(()));
stub!(register_spot(ex: &mut Exchange, u: &User, t: &SideMap) -> Result<u64, ActionError> = Ok(1));
stub!(register_hl(ex: &mut Exchange, u: &User, spot: u64, px: &UString, sz: &UString, n: u64, seeded: u64) -> Check = Ok(()));
stub!(request_evm(ex: &mut Exchange, t: u64, a: &[u8; 20], w: i8) -> Check = Ok(()));
stub!(set_full_name(ex: &mut Exchange, t: u64, s: String) -> Check = Ok(()));
stub!(set_annotation(ex: &mut Exchange, t: u64, a: Annotation) -> Check = Ok(()));
stub!(set_share(ex: &mut Exchange, t: u64, s: u64) -> Check = Ok(()));
stub!(set_label(ex: &mut Exchange, u: &User, s: String) -> Check = Ok(()));
stub!(enable_freeze(ex: &mut Exchange, t: u64) -> Check = Ok(()));
stub!(freeze_user(ex: &mut Exchange, t: u64, u: &User, f: bool) -> Check = Ok(()));
stub!(revoke_freeze(ex: &mut Exchange, t: u64) -> Check = Ok(()));
stub!(enable_quote(ex: &mut Exchange, u: &User, t: u64, f: bool) -> Check = Ok(()));
stub!(disable_quote(ex: &mut Exchange, t: u64) -> Check = Ok(()));
stub!(fee_sweep(ex: &mut Exchange, f: bool) -> () = ());
impl Exchange {
    #[inline(always)] fn token(&self, t: u64) -> Result<u64, ActionError> { if t < self.tokens_len { Ok(t) } else { Err(ActionError::Token(t)) } }
}
#[inline(always)] fn short(s: &UString) -> Result<&UString, ActionError> { if s.0.len().min(101) == 101 { Err(ActionError::TooLong) } else { Ok(s) } }
#[inline(always)] fn few<T>(v: &Vec<T>) -> Result<&Vec<T>, ActionError> { if v.len() <= 10_000 { Ok(v) } else { Err(ActionError::TooLong) } }
#[inline(always)] fn num(v: u64) -> Result<u64, ActionError> { if v < 0x0ccc_cccc_cccc_cccc { Ok(v) } else { Err(ActionError::Range(v)) } }
#[inline(always)]
fn gate(ex: &mut Exchange, user: &User, a: &SpotDeployAction) -> Check {
    let key = *user;
    if ex.halted { return Err(ActionError::Halted); }
    pre1(ex, user, a)?;
    let info = ex.users.get(&key).unwrap_or(&*DEFAULT);
    let ok = if info.class == Class::C4 { ex.allow4 == Some(true) } else { ex.allow_hi || info.class < Class::C3 };
    if !ok { return Err(ActionError::Class); }
    pre2(ex, a)?;
    Ok(())
}
#[inline(never)]
pub fn spot_deploy(a: &SpotDeployAction, user: User, ex: &mut Exchange) -> Out {
    match gate(ex, &user, a) { Ok(()) => {}, Err(e) => return Err(e) }
    let mode = ex.mode;
    use SpotDeployAction::*;
    match a {
        RegisterToken(spec) => {
            Ok(Success::A8(register_token(ex, &user, check_spec(TokenSpec { name: UString(spec.name.0.clone()), sz_decimals: spec.sz_decimals, wei_decimals: spec.wei_decimals })?, 100_000, None, None)?))
        }
        RegisterToken2 { spec, max_gas, full_name } => Ok(Success::A8(register_token2(ex, &user, spec, *max_gas, full_name.as_ref())?)),
        UserGenesis { token, user_and_wei, existing_token_and_wei, blacklist_users } => {
            let token = *token;
            let t = ex.meta.validate_token(token)?;
            if blacklist_users.is_some() && ex.mode == 3 { return Err(ActionError::Mode); }
            if user_and_wei.len() > 10_000 { return Err(ActionError::TooLong); }
            let uw = user_and_wei.as_slice();
            let ew = few(existing_token_and_wei)?.as_slice();
            let bl = match blacklist_users { None => None, Some(v) => Some(few(v)?) };
            user_genesis(ex, &user, t, uw, ew, bl)?;
            Ok(Success::Unit)
        }
        Genesis { token, max_supply, no_hyperliquidity } => {
            let token = *token;
            let nh = *no_hyperliquidity;
            let t = ex.meta.validate_token(token)?;
            let ms = short(max_supply)?;
            genesis(ex, mode, t, &ms.0, nh)?;
            Ok(Success::Unit)
        }
        RegisterSpot { tokens } => Ok(Success::A9(register_spot(ex, &user, tokens)?)),
        RegisterHyperliquidity { spot, start_px, order_sz, n_orders, n_seeded_levels } => {
            let spot = num(*spot)?;
            if spot > 9999 || spot >= ex.spots_len { return Err(ActionError::N(spot)); }
            let px = short(start_px)?;
            let sz = short(order_sz)?;
            let n = num(*n_orders)?;
            let seeded = n_seeded_levels.map(num).transpose()?.unwrap_or(0);
            register_hl(ex, &user, spot, px, sz, n, seeded)?;
            fee_sweep(ex, true);
            Ok(Success::Unit)
        }
        RequestEvmContract { token, address, evm_extra_wei_decimals } => {
            let (token, w) = (*token, *evm_extra_wei_decimals);
            if mode == 3 && !ex.evm_flag { return Err(ActionError::Mode); }
            let t = ex.token(token)?;
            request_evm(ex, t, address, w)?;
            Ok(Success::Unit)
        }
        SetFullName { token, full_name } => {
            let t = ex.token(*token)?;
            let s = short(full_name)?.0.clone();
            set_full_name(ex, t, s)?;
            Ok(Success::Unit)
        }
        SetTokenAnnotation { token, annotation } => {
            let t = ex.token(*token)?;
            set_annotation(ex, t, annotation.clone())?;
            Ok(Success::Unit)
        }
        SetDeployerTradingFeeShare { token, share } => {
            let t = ex.token(*token)?;
            set_share(ex, t, parse_share(&short(share)?.0)?)?;
            Ok(Success::Unit)
        }
        SetDeployerLabel { label } => {
            let l = short(label)?.0.clone();
            match label_check(&l) {
                LabelCheck::BadLen => return Err(ActionError::Msg("deployer label must be between 2 and 4 characters long")),
                LabelCheck::Canonical => return Err(ActionError::Msg("deployer label cannot use canonical name")),
                LabelCheck::Upper => return Err(ActionError::Msg("deployer label only accepts lower case characters")),
                LabelCheck::Ok => {}
            }
            set_label(ex, &user, l)?;
            Ok(Success::Unit)
        }
        EnableFreezePrivilege { token } => { enable_freeze(ex, *token)?; Ok(Success::Unit) }
        FreezeUser { token, user: u, freeze } => { let t = ex.token(*token)?; freeze_user(ex, t, u, *freeze)?; Ok(Success::Unit) }
        RevokeFreezePrivilege { token } => { let t = ex.token(*token)?; revoke_freeze(ex, t)?; Ok(Success::Unit) }
        EnableQuoteToken { token } => { let t = ex.token(*token)?; enable_quote(ex, &user, t, false)?; Ok(Success::Unit) }
        DisableQuoteToken { token } => { let t = ex.token(*token)?; disable_quote(ex, t)?; Ok(Success::Unit) }
    }
}
fn main() {
    black_box([pre1 as *const (), pre2 as *const (), check_spec as *const (), register_token as *const (), register_token2 as *const (), user_genesis as *const (), genesis as *const (), register_spot as *const (), register_hl as *const (), request_evm as *const (), set_full_name as *const (), set_annotation as *const (), set_share as *const (), set_label as *const (), enable_freeze as *const (), freeze_user as *const (), revoke_freeze as *const (), enable_quote as *const (), disable_quote as *const (), fee_sweep as *const ()]);
    let mut ex: Box<Exchange> = unsafe { Box::new_zeroed().assume_init() };
    let f: fn(&SpotDeployAction, User, &mut Exchange) -> Out = black_box(spot_deploy);
    let a = black_box(SpotDeployAction::EnableFreezePrivilege { token: 1 });
    let _ = black_box(f(&a, User([0; 20]), &mut ex));
}
