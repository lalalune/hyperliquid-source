//! State, actions and callees of the spot deploy handler.
use lower::{label_rule, parse_share, validate_genesis, L1Error, LabelError, Mode, SpotLedger, User, UserRow, EMPTY};
use std::hint::black_box;
#[repr(C)] pub struct SpotInfo { pub tokens: [usize; 2], _r: [u64; 2] }
#[repr(C)] pub struct TokenInfo { _r: [u64; 43] }
#[repr(C)] pub struct SpotMeta { pub universe: Vec<SpotInfo>, pub tokens: Vec<TokenInfo> }
pub type Users = indexmap::IndexMap<User, UserRow>;
#[repr(C)]
pub struct State<const P: usize> { _p0: [u64; 16], pub ledger: SpotLedger, pub spot_meta: SpotMeta, _p1: [u8; 0x7b8 - 0xc0], pub policy: Policy, pub allow_portfolio: bool, _p2: [u8; P], pub users: Users, _p3: [u8; 0xb9a - 0x968 - std::mem::size_of::<Users>()], pub mode: Mode, _p4: [u8; 0x37d9 - 0xb9b], pub evm_open: bool, _p5: [u8; 0x42ac - 0x37da], pub halted: bool }
pub type ShortState = State<{ 0x968 - 0x7ba }>;
pub type LongState = State<{ 0x14d8 - 0x7ba }>;
const _: [(); 0x968] = [(); std::mem::offset_of!(ShortState, users)];
const _: [(); 0x42ac] = [(); std::mem::offset_of!(ShortState, halted)];
const _: [(); 0x4e1c] = [(); std::mem::offset_of!(LongState, halted)];
const _: [(); 0x4349] = [(); std::mem::offset_of!(LongState, evm_open)];
#[macro_export]
macro_rules! fat { ($t:ty) => { if std::mem::size_of::<$t>() > 1 << 20 { std::process::abort(); } if std::mem::align_of::<$t>() > 1 << 20 { std::process::abort(); } if std::mem::size_of::<$t>() > 1 << 21 { std::process::abort(); } } }
/// Reply of a handler, 0x80 bytes; an error takes the free tag 0xf.
pub enum Reply { Pad([u128; 7]), A1, A2, A3, A4, A5, A6, A7, Token(usize), Spot(usize), A10, Id([u8; 32]), A12, A13, Done }
const _: [(); 0x80] = [(); std::mem::size_of::<Result<Reply, L1Error>>()];
#[derive(Clone)] #[repr(C)] pub struct Spec { pub name: String, pub sz: u8, pub wei: u8 }
#[repr(C)] pub struct Annotation { a: String, b: String, c: String, d: String }
impl Clone for Annotation { #[inline(never)] fn clone(&self) -> Self { Annotation { a: self.a.clone(), b: self.b.clone(), c: self.c.clone(), d: self.d.clone() } } }
#[repr(C)] pub struct Register { pub spec: Spec, pub full_name: Option<String>, pub max_gas: u64 }
#[repr(C)] pub struct UserGenesis { pub users: Vec<(User, u64)>, pub existing: Vec<(usize, u64)>, pub blacklist: Option<Vec<(User, bool)>>, pub token: usize }
#[repr(C)] pub struct Genesis { pub max_supply: String, pub token: usize, pub no_hyperliquidity: bool }
#[repr(C)] pub struct Hyperliquidity { pub seeded: Option<usize>, pub start_px: String, pub order_sz: String, pub spot: usize, pub n_orders: usize }
#[repr(C)] pub struct EvmContract { pub token: usize, pub address: User, pub evm_extra_wei_decimals: i8 }
#[repr(C)] pub struct Freeze { pub token: usize, pub address: User, pub flag: bool }
#[repr(C)] pub struct Named { pub name: String, pub token: usize }
#[repr(C)] pub struct Annotated { pub annotation: Annotation, pub token: usize }
pub enum Action { A0(Spec), A1(Register), A2(UserGenesis), A3(Genesis), A4([usize; 2]), A5(Hyperliquidity), A6(EvmContract), A7(Named), A8(Annotated), A9(Named), A10(String), A11(usize), A12(Freeze), A13(usize), A14(usize), A15(usize) }
const _: [(); 0x68] = [(); std::mem::size_of::<Action>()];
/// Setting that decides for an account of kind K4; only the comparison with one of at least three values is observed.
#[derive(Clone, Copy, PartialEq, Eq)] #[repr(u8)] pub enum Policy { P0, P1, P2 }
pub type R<T> = Result<T, L1Error>;
macro_rules! out { ($($n:ident($($a:ident: $t:ty),*) -> $r:ty = $v:expr;)*) => { $(#[inline(never)] pub fn $n<const P: usize>(state: &mut State<P>, $($a: $t),*) -> R<$r> { black_box((state as *mut State<P>, $(&$a),*)); if black_box(1) == 2 { return Err(L1Error::Text(String::from(stringify!($n)))); } Ok($v) })*
    pub fn keep_all<const P: usize>() { $(black_box($n::<P> as fn(&mut State<P>, $($t),*) -> R<$r>);)* black_box(fee_sweep::<P> as fn(&mut State<P>, u32)); } } }
out! {
    check_deployer(user: &User, action: &Action) -> () = ();
    check_class(action: &Action) -> () = ();
    register_token(user: &User, spec: Spec, max_gas: u64, token: Option<usize>, name: Option<&String>) -> usize = black_box(1);
    register_token2(user: &User, spec: &Spec, max_gas: u64, name: Option<&String>) -> usize = black_box(1);
    user_genesis(user: &User, token: u64, users: &[(User, u64)], existing: &[(usize, u64)], blacklist: Option<&Vec<(User, bool)>>) -> () = ();
    genesis(mode: Mode, token: u64, max_supply: &str, no: bool) -> () = ();
    register_spot(user: &User, tokens: &[usize; 2]) -> usize = black_box(1);
    register_hyperliquidity(user: &User, spot: usize, start_px: &String, order_sz: &String, n_orders: usize, seeded: usize) -> () = ();
    register_contract(token: usize, address: &User, evm_extra_wei_decimals: i8) -> () = ();
    set_full_name(token: usize, name: String) -> () = ();
    set_annotation(token: usize, annotation: Annotation) -> () = ();
    set_fee_share(token: usize, share: u64) -> () = ();
    set_label(user: &User, label: String) -> () = ();
    enable_freeze(token: usize) -> () = ();
    freeze_user(token: usize, address: &User, flag: bool) -> () = ();
    revoke_freeze(token: usize) -> () = ();
    enable_quote(user: &User, token: usize, flag: bool) -> () = ();
    enable_aligned(token: usize) -> () = ();
}
#[inline(never)] pub fn spec_guard(spec: Spec) -> R<Spec> { if spec.name.len() > 6 { return Err(L1Error::Text(spec.name)); } Ok(spec) }
#[inline(never)] pub fn user_row<'a>(users: &'a Users, user: &User) -> Option<&'a UserRow> { users.get(user) }
/// The row of an account or the shared empty row; one of the three copies of the handler calls it, the others contain it.
#[cfg_attr(feature = "lookup-call", inline(never))]
pub fn user_state<'a, const P: usize>(state: &'a State<P>, user: &User) -> &'a UserRow { user_row(&state.users, user).unwrap_or(&EMPTY) }
pub fn is_last(mode: &Mode) -> bool { *mode == Mode::D }
pub fn wire(n: usize) -> R<usize> { if n < usize::MAX / 20 { Ok(n) } else { Err(L1Error::OutOfRange(n)) } }
#[inline(never)] pub fn fee_sweep<const P: usize>(state: &mut State<P>, days: u32) { black_box((state as *mut State<P>, days)); }
pub fn wire_opt<T>(n: Option<usize>, _t: T) -> R<Option<usize>> { fat!(T); n.map(wire).transpose() }
pub fn evm_ready<const P: usize, T>(state: &State<P>, mode: Mode, _t: T) -> R<()> { fat!(T); if mode == Mode::D && !state.evm_open { return Err(L1Error::NotAllowedNow); } Ok(()) }
pub fn short_text<T>(text: &String, _t: T) -> R<()> { fat!(T); if text.len() > 100 { return Err(L1Error::TextTooLong); } Ok(()) }
impl SpotMeta {
    pub fn is_pair<T>(&self, pair: usize, _t: T) -> bool { fat!(T); pair < 10_000 && pair < self.universe.len() }
    pub fn check_spot(&self, pair: usize) -> R<usize> { if !self.is_pair(pair, 0u8) { return Err(L1Error::InvalidSpot(pair)); } Ok(pair) }
    pub fn check_token(&self, token: usize) -> R<usize> { if token >= self.tokens.len() { return Err(L1Error::InvalidToken(token)); } Ok(token) }
}
pub trait Length { fn length(&self) -> usize; }
impl Length for String { fn length(&self) -> usize { self.len() } }
impl<T> Length for Vec<T> { fn length(&self) -> usize { self.len() } }
pub fn label_error(e: LabelError) -> &'static str { match e { LabelError::Length => "deployer label must be between 2 and 4 characters long", LabelError::Canonical => "deployer label cannot use canonical name", LabelError::Case => "deployer label only accepts lower case characters" } }
