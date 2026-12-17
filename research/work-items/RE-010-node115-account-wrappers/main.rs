//! RE-010 comparison roots for the #115 central wrapper entries.
//! Adapted from the MIT ad_res_unit experiment in the adjacent logic packet.
//! Exchange fields are projections. black_box helpers are ABI boundaries,
//! not the handler implementations. Only the outer roots are compared.
#![forbid(unsafe_code)]

mod other;

use indexmap::IndexMap;
use std::collections::BTreeSet;
use std::hash::{BuildHasher, Hasher};
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

#[derive(Clone, Copy, Default)]
pub struct SipState {
    pub k0: u64,
    pub k1: u64,
}

#[derive(Clone, Copy)]
/// Only the single 20-byte write used by User::hash is in scope here.
pub struct SipH {
    v0: u64,
    v1: u64,
    v2: u64,
    v3: u64,
    tail: u64,
}

#[inline(never)]
fn mixing_pair(a: u64, b: u64, r: u32) -> (u64, u64) {
    let sum = a.wrapping_add(b);
    (sum, b.rotate_left(r) ^ sum)
}
impl SipH {
    #[inline(always)]
    fn round(&mut self) {
        (self.v0, self.v1) = mixing_pair(self.v0, self.v1, 13);
        (self.v2, self.v3) = mixing_pair(self.v2, self.v3, 16);
        (self.v0, self.v3) = mixing_pair(self.v0.rotate_left(32), self.v3, 21);
        (self.v2, self.v1) = mixing_pair(self.v2, self.v1, 17);
        self.v2 = self.v2.rotate_left(32)
    }
    #[inline(always)]
    fn block(&mut self, word: u64) {
        self.v3 ^= word;
        self.round();
        self.v0 ^= word;
    }
}
impl Hasher for SipH {
    #[inline(always)]
    fn write(&mut self, b: &[u8]) {
        assert_eq!(b.len(), 20);
        self.block(u64::from_le_bytes(b[0..8].try_into().unwrap()));
        self.block(u64::from_le_bytes(b[8..16].try_into().unwrap()));
        self.tail = u64::from(u32::from_le_bytes(b[16..20].try_into().unwrap())) | 20u64 << 56;
    }
    #[inline(always)]
    fn finish(&self) -> u64 {
        let mut h = *self;
        h.block(h.tail);
        h.v2 ^= 255;
        h.round();
        h.round();
        h.round();
        h.v0 ^ h.v1 ^ h.v2 ^ h.v3
    }
}

impl BuildHasher for SipState {
    type Hasher = SipH;

    #[inline(always)]
    fn build_hasher(&self) -> SipH {
        SipH {
            tail: 0,
            v0: self.k0 ^ 0x736f6d6570736575,
            v1: self.k1 ^ 0x646f72616e646f6d,
            v2: self.k0 ^ 0x6c7967656e657261,
            v3: self.k1 ^ 0x7465646279746573,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);

impl AsRef<[u8; 20]> for User {
    #[inline(always)]
    fn as_ref(&self) -> &[u8; 20] {
        &self.0
    }
}

impl PartialEq for User {
    fn eq(&self, other: &Self) -> bool {
        eq_lib::UserKeyEq::outer_eq(self, other)
    }
}

impl std::hash::Hash for User {
    #[inline(always)]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}

#[repr(C)]
pub struct Exchange {
    pub _pad0: [u8; 0xb78],
    pub prior_keys: BTreeSet<User>,
    pub gap: [u8; 10],
    pub mode: u8,
    pub _pad1: [u8; 0x3ca0 - 0xb9b],
    pub alias_table: IndexMap<User, User, SipState>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Market {
    Perp(usize),
    Spot(usize),
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AuxKey {
    Dex(usize),
    Market(Market),
    Token(usize),
    Outcome,
    Explicit(bool),
}
pub type AuxSet = BTreeSet<AuxKey>;

#[repr(u16)]
pub enum ActionError {
    A0 = 0,
    WrongMode = 0x91,
    PriorKey = 0x120,
    Overflow(u64) = 0x154,
    Other([u128; 6]) = 417,
}

#[repr(u8)]
pub enum ActionResultWrap {
    A0 = 0,
    A1 = 1,
    A2 = 2,
    A3 = 3,
    A4 = 4,
    A5 = 5,
    A6 = 6,
    A7 = 7,
    A8 = 8,
    A9 = 9,
    A10 = 10,
    A11 = 11,
    A12 = 12,
    A13 = 13,
    OkUnit = 14,
    Err(ActionError) = 15,
    Ok([u128; 7]) = 16,
}

pub struct Act(pub [u32; 22]);

#[inline(never)]
fn alias_override(ex: &Exchange, user: &User) -> Option<User> {
    if black_box(false) {
        panic!("ov");
    }
    black_box((ex as *const _ as usize, user as *const _ as usize));
    black_box(None)
}

#[inline(never)]
fn check1(ex: &Exchange, eff: &User, aux: &AuxSet) -> Result<(), ActionError> {
    if black_box(false) {
        panic!("c1");
    }
    black_box((
        ex as *const _ as usize,
        eff as *const _ as usize,
        aux as *const _ as usize,
    ));
    black_box(Ok(()))
}

#[inline(never)]
fn check2(ex: &Exchange, mut eff: User, aux: AuxSet, flag: u8) -> Result<(), ActionError> {
    if black_box(false) {
        panic!("c2");
    }
    black_box(&mut eff);
    black_box((ex as *const _ as usize, flag));
    for kv in aux {
        black_box(kv);
    }
    black_box(Ok(()))
}

#[inline(never)]
fn use_into_iter_other(mut m: AuxSet) {
    m.insert(AuxKey::Market(Market::Spot(1)));
    m.insert(AuxKey::Token(2));
    m.insert(AuxKey::Dex(0));
    m.insert(AuxKey::Outcome);
    for kv in m {
        black_box(kv);
    }
}

// The expression selecting the keys is evaluated only after both prior-key tests.
macro_rules! admit {
    ($ex:ident,$user:ident,$select:expr) => {
        let mut effective;
        if let Some(ov) = alias_override($ex, $user) {
            effective = ov;
        } else {
            effective = *$user;
            let k = *$user;
            if let Some(&a) = $ex.alias_table.get(&k) {
                effective = a;
            }
        }
        if $ex.prior_keys.contains($user) || $ex.prior_keys.contains(&effective) {
            return ActionResultWrap::Err(ActionError::PriorKey);
        }
        let aux = $select;
        if let Err(e) = check1($ex, &effective, &aux) {
            return ActionResultWrap::Err(e);
        }
        if let Err(e) = check2($ex, effective, aux, 0) {
            return ActionResultWrap::Err(e);
        }
    };
}
#[inline(never)]
pub fn e2b_claim(ex: &mut Exchange, user: &User) -> ActionResultWrap {
    admit!(ex, user, AuxSet::new());
    match credit(ex, user) {
        Ok(()) => ActionResultWrap::OkUnit,
        Err(e) => ActionResultWrap::Err(e),
    }
}

#[inline(never)]
fn credit(ex: &mut Exchange, user: &User) -> Result<(), ActionError> {
    black_box((ex, user));
    black_box(Ok(()))
}

#[inline(never)]
fn sink_value(act: &Act, mut u: User, ex: &mut Exchange) -> ActionResultWrap {
    black_box((&mut u, act, ex));
    black_box(ActionResultWrap::OkUnit)
}
#[inline(never)]
fn sink_ref(act: &Act, u: &User, ex: &mut Exchange) -> ActionResultWrap {
    black_box((u, act, ex));
    black_box(ActionResultWrap::OkUnit)
}
#[inline(never)]
fn sink_spot(act: u32, u: &User, ex: &mut Exchange) -> ActionResultWrap {
    black_box((u, act, ex));
    black_box(ActionResultWrap::OkUnit)
}
#[inline(never)]
fn abstract_user(
    ex: &mut Exchange,
    mut u: User,
    orig: &User,
    flag: u32,
    mode: bool,
) -> Result<(), ActionError> {
    black_box((ex, &mut u, orig, flag, mode));
    black_box(Ok(()))
}
#[inline(never)]
fn reassess(ex: &mut Exchange, now: &[u32; 3]) {
    black_box((ex, now));
}
#[inline(never)]
fn insert_key(aux: &mut AuxSet, key: AuxKey) -> bool {
    aux.insert(key)
}
#[inline(never)]
pub fn e2b_dexvalue(ex: &mut Exchange, user: &User, act: &Act) -> ActionResultWrap {
    admit!(
        ex,
        user,
        match to_keys(select::<false>()) {
            Ok(set) => set,
            Err(e) => return ActionResultWrap::Err(e),
        }
    );
    sink_value(act, *user, ex)
}
#[inline(never)]
pub fn e2b_dexref(ex: &mut Exchange, user: &User, act: &Act) -> ActionResultWrap {
    admit!(
        ex,
        user,
        match to_keys(select::<false>()) {
            Ok(set) => set,
            Err(e) => return ActionResultWrap::Err(e),
        }
    );
    sink_ref(act, user, ex)
}
#[inline(never)]
pub fn e2b_outcomevalue(ex: &mut Exchange, user: &User, act: &Act) -> ActionResultWrap {
    admit!(
        ex,
        user,
        match to_keys(select::<true>()) {
            Ok(set) => set,
            Err(e) => return ActionResultWrap::Err(e),
        }
    );
    sink_value(act, *user, ex)
}
#[inline(never)]
pub fn e2b_spot(ex: &mut Exchange, user: &User, flag: u32) -> ActionResultWrap {
    admit!(ex, user, AuxSet::new());
    sink_spot(u32::from(flag as u8), user, ex)
}
#[inline(never)]
pub fn e2b_enable(ex: &mut Exchange, user: &User) -> ActionResultWrap {
    admit!(ex, user, AuxSet::new());
    match abstract_user(ex, *user, user, 2, false) {
        Ok(()) => ActionResultWrap::OkUnit,
        Err(e) => ActionResultWrap::Err(e),
    }
}
#[inline(never)]
pub fn e2b_agent(ex: &mut Exchange, user: &User, flag: u32) -> ActionResultWrap {
    admit!(ex, user, AuxSet::new());
    match abstract_user(ex, *user, user, u32::from(flag as u8), false) {
        Ok(()) => ActionResultWrap::OkUnit,
        Err(e) => ActionResultWrap::Err(e),
    }
}
#[inline(never)]
pub fn e2b_reassess(ex: &mut Exchange, user: &User) -> ActionResultWrap {
    admit!(ex, user, AuxSet::new());
    if ex.mode == 3 {
        ActionResultWrap::Err(ActionError::WrongMode)
    } else {
        reassess(ex, &[0xf6401a, 0, 0]);
        ActionResultWrap::OkUnit
    }
}
#[inline(always)]
fn select<const OUTCOME: bool>() -> Result<AuxSet, ActionError> {
    let mut keys = AuxSet::new();
    insert_key(
        &mut keys,
        if OUTCOME {
            AuxKey::Outcome
        } else {
            AuxKey::Dex(0)
        },
    );
    Ok(keys)
}
#[inline(always)]
fn to_keys<E>(input: Result<AuxSet, E>) -> Result<AuxSet, ActionError>
where
    ActionError: From<E>,
{
    Ok(input?)
}

#[inline(never)]
pub fn e2b_nop(ex: &mut Exchange, user: &User) -> ActionResultWrap {
    admit!(ex, user, AuxSet::new());
    ActionResultWrap::OkUnit
}
#[inline(never)]
pub fn e2b_value(ex: &mut Exchange, user: &User, act: &Act) -> ActionResultWrap {
    admit!(ex, user, AuxSet::new());
    sink_value(act, *user, ex)
}
#[inline(never)]
pub fn e2b_borrow(ex: &mut Exchange, user: &User, act: &Act) -> ActionResultWrap {
    admit!(ex, user, AuxSet::new());
    sink_ref(act, user, ex)
}
#[inline(never)]
fn ack(ex: &mut Exchange, mut user: User, act: &Act) -> Result<(), ActionError> {
    black_box((ex, &mut user, act));
    black_box(Ok(()))
}
#[inline(never)]
fn validator(ex: &mut Exchange, user: &User, act: &Act) -> Result<(), ActionError> {
    black_box((ex, user, act));
    black_box(Ok(()))
}
#[inline(never)]
pub fn e2b_ack(ex: &mut Exchange, user: &User, act: &Act) -> ActionResultWrap {
    admit!(ex, user, AuxSet::new());
    match ack(ex, *user, act) {
        Ok(()) => ActionResultWrap::OkUnit,
        Err(e) => ActionResultWrap::Err(e),
    }
}
#[inline(never)]
pub fn e2b_validator(ex: &mut Exchange, user: &User, act: &Act) -> ActionResultWrap {
    admit!(ex, user, AuxSet::new());
    match validator(ex, user, act) {
        Ok(()) => ActionResultWrap::OkUnit,
        Err(e) => ActionResultWrap::Err(e),
    }
}
#[inline(never)]
fn vault(ex: &mut Exchange, user: &User, mut payload: [u8; 22]) -> Result<(), ActionError> {
    black_box((ex, user, &mut payload));
    black_box(Ok(()))
}
#[inline(never)]
pub fn e2b_vault(ex: &mut Exchange, user: &User, act: &[u8; 22]) -> ActionResultWrap {
    admit!(
        ex,
        user,
        match to_keys(select::<false>()) {
            Ok(k) => k,
            Err(e) => return ActionResultWrap::Err(e),
        }
    );
    match vault(ex, user, *act) {
        Ok(()) => ActionResultWrap::OkUnit,
        Err(e) => ActionResultWrap::Err(e),
    }
}
#[inline(never)]
fn outcome_deploy(act: &[u64; 29], mut user: User, ex: &mut Exchange) -> ActionResultWrap {
    black_box((act, &mut user, ex));
    black_box(ActionResultWrap::OkUnit)
}
#[inline(never)]
pub fn e2b_deploy(ex: &mut Exchange, user: &User, act: &[u64; 29]) -> ActionResultWrap {
    admit!(
        ex,
        user,
        match to_keys(select::<true>()) {
            Ok(k) => k,
            Err(e) => return ActionResultWrap::Err(e),
        }
    );
    outcome_deploy(act, *user, ex)
}

#[inline(never)]
fn reserve(ex: &mut Exchange, u: &User, fee: u64, rest: &[u8; 21]) -> Result<(), ActionError> {
    black_box((ex, u, fee, rest));
    black_box(Ok(()))
}
#[inline(never)]
pub fn e2b_reserve(ex: &mut Exchange, user: &User, act: &(u64, [u8; 21])) -> ActionResultWrap {
    admit!(ex, user, AuxSet::new());
    let u = *user;
    if let Err(e) = checked(act.0) {
        return ActionResultWrap::Err(e);
    }
    if let Err(e) = reserve(ex, &u, act.0, &act.1) {
        return ActionResultWrap::Err(e);
    }
    ActionResultWrap::OkUnit
}

#[inline(always)]
fn checked(input: u64) -> Result<u64, ActionError> {
    if input < LIMIT {
        Ok(input)
    } else {
        Err(ActionError::Overflow(input))
    }
}
const LIMIT: u64 = 0xccccccccccccccc;
#[repr(C)]
pub struct Delegation {
    prefix: [u64; 4],
    amount: u64,
    pad: [u8; 8],
    dest: User,
    flag: u8,
    remove: u8,
}
#[inline(never)]
fn withdraw(ex: &mut Exchange, user: &User, amount: u64) -> Result<(), ActionError> {
    black_box((ex, user, amount));
    black_box(Ok(()))
}
#[inline(never)]
fn delegate(
    ex: &mut Exchange,
    user: &User,
    dest: &User,
    amount: u64,
    remove: u8,
) -> Result<(), ActionError> {
    black_box((ex, user, dest, amount, remove));
    black_box(Ok(()))
}
#[inline(never)]
pub fn e2b_withdraw(ex: &mut Exchange, user: &User, amount: u64) -> ActionResultWrap {
    admit!(ex, user, AuxSet::new());
    if let Err(e) = checked(amount) {
        return ActionResultWrap::Err(e);
    }
    if let Err(e) = withdraw(ex, user, amount) {
        return ActionResultWrap::Err(e);
    }
    ActionResultWrap::OkUnit
}
#[inline(never)]
pub fn e2b_delegate(ex: &mut Exchange, user: &User, act: &Delegation) -> ActionResultWrap {
    admit!(ex, user, AuxSet::new());
    let dest = act.dest;
    if let Err(e) = checked(act.amount) {
        return ActionResultWrap::Err(e);
    }
    if let Err(e) = delegate(ex, user, &dest, act.amount, act.remove) {
        return ActionResultWrap::Err(e);
    }
    ActionResultWrap::OkUnit
}
fn main() {
    let mut ex = Exchange {
        _pad0: [0; 0xb78],
        prior_keys: BTreeSet::new(),
        gap: [0; 10],
        mode: 0,
        _pad1: [0; 0x3ca0 - 0xb9b],
        alias_table: IndexMap::with_hasher(SipState::default()),
    };
    let u = User([1; 20]);
    let act = Act([7; 22]);
    use_into_iter_other(AuxSet::new());
    other::touch_other(&mut ex.alias_table, u);
    let _ = black_box(check2(&ex, u, AuxSet::new(), black_box(1)));
    black_box(abstract_user(&mut ex, u, &u, black_box(1), black_box(true))).ok();
    reassess(&mut ex, black_box(&[1, 2, 3]));
    black_box(e2b_dexvalue(&mut ex, &u, &act));
    black_box(e2b_dexref(&mut ex, &u, &act));
    black_box(e2b_outcomevalue(&mut ex, &u, &act));
    black_box(e2b_spot(&mut ex, &u, black_box(0)));
    black_box(e2b_enable(&mut ex, &u));
    black_box(e2b_agent(&mut ex, &u, black_box(1)));
    black_box(e2b_reassess(&mut ex, &u));

    black_box(e2b_nop(&mut ex, &u));
    black_box(e2b_deploy as *const ());
    black_box(e2b_deploy(&mut ex, &u, &black_box([1; 29])));
    black_box(e2b_vault(&mut ex, &u, &black_box([1; 22])));
    black_box(e2b_value(&mut ex, &u, &act));
    black_box(e2b_borrow(&mut ex, &u, &act));
    black_box(e2b_validator as *const ());
    black_box(e2b_validator(&mut ex, &u, black_box(&act)));
    black_box(e2b_ack(&mut ex, &u, &act));
    black_box(e2b_withdraw(&mut ex, &u, black_box(7)));
    let del = black_box(Delegation {
        prefix: [0; 4],
        amount: 0,
        pad: [0; 8],
        dest: u,
        flag: 0,
        remove: 0,
    });
    black_box(e2b_delegate(&mut ex, &u, &del));
    black_box(e2b_reserve(&mut ex, &u, &black_box((1, [0; 21]))));
    black_box(e2b_claim(&mut ex, &u));
}

#[test]
fn probe_address_hash() {
    let data = std::fs::read_to_string(std::env::var_os("HASH_VECTORS").unwrap()).unwrap();
    let number = |text: &str| u64::from_str_radix(text.trim_start_matches("0x"), 16).unwrap();
    let mut checked = 0;
    for row in data.lines().skip(1) {
        let fields: Vec<_> = row.split('\t').collect();
        if fields[1] != "hash20" {
            continue;
        }
        let seed = SipState {
            k0: number(fields[3]),
            k1: number(fields[4]),
        };
        let key = User(std::array::from_fn(|i| {
            number(&fields[5][2 * i..2 * i + 2]) as u8
        }));
        assert_eq!(seed.hash_one(key), number(fields[6]), "{row}");
        checked += 1;
    }
    assert_eq!(checked, 1100);
}
