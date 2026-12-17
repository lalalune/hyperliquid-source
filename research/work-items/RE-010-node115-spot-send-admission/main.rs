//! RE-010 #3924. Arm 29 in the central switch. Compile to an object only.
//! Reuse the comparison harness's allocator, User, and IndexMap hasher.
include!("user.rs");

#[repr(C)]
pub struct Exchange {
    pub _a: [u8; 0x90],
    pub spot: [u8; 16],
    pub _b: [u8; 0xb78 - 0xa0],
    pub prior_keys: BTreeSet<User>,
    pub _pad1: [u8; 0x3ca0 - 0xb78 - 24],
    pub alias_table: IndexMap<User, User, SipState>,
    pub tail: [u8; 0x42ac - 0x3ca0 - std::mem::size_of::<IndexMap<User, User, SipState>>()],
    pub disabled: bool,
}

// A 24-byte ordered set, consumed by the second check.
type AuxMap = BTreeSet<Key>;

#[repr(u16)]
pub enum ActionError {
    DuplicateVault(User) = 0,
    Unknown(String) = 0x107,
    Disabled = 0x108,
    TooLong(*const String) = 0x158,
    PriorKey = 0x120,
    Opaque([std::mem::MaybeUninit<u128>; 6]) = 417,
}

// Retain the 15 success tags and 16-byte alignment for the Result niche.
#[repr(u8)]
pub enum Success {
    A0([std::mem::MaybeUninit<u128>; 7]) = 0,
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
    Unit = 14,
}
pub type ActionResultWrap = Result<Success, ActionError>;

// These declarations leave all service implementations unresolved. Adapters
// keep the measured Rust calls local, except for the indirect token lookup.
// The class check takes ownership of the tree, including on unwind.
unsafe extern "Rust" {
    safe fn token(text: &str, spot: &[u8; 16]) -> Option<usize>;
    safe fn resolve(ex: &Exchange, user: &User) -> Option<User>;
    safe fn check_frozen(ex: &Exchange, eff: &User, aux: &AuxMap) -> Result<(), ActionError>;
    safe fn check_class(
        ex: &Exchange,
        eff: &mut User,
        aux: &mut std::mem::ManuallyDrop<AuxMap>,
        flag: u8,
    ) -> Result<(), ActionError>;
    safe fn spot_send(a: &Transfer, user: &mut User, ex: &mut Exchange) -> ActionResultWrap;
}
#[inline(never)]
fn alias_override(ex: &Exchange, user: &User) -> Option<User> {
    resolve(ex, user)
}
#[inline(never)]
fn check1(ex: &Exchange, eff: &User, aux: &AuxMap) -> Result<(), ActionError> {
    check_frozen(ex, eff, aux)
}
#[inline(never)]
fn check2(ex: &Exchange, mut eff: User, aux: AuxMap, flag: u8) -> Result<(), ActionError> {
    check_class(ex, &mut eff, &mut std::mem::ManuallyDrop::new(aux), flag)
}
#[inline(never)]
fn use_into_iter_other(m: AuxMap) {
    for kv in m {
        black_box(kv);
    }
}

include!("keys.rs");
use AdmissionKey as Key;
type Selection = Result<AuxMap, ActionError>;
mod transfers {
    use super::*;
    type Selection = AuxMap;
    include!("collector.rs");
}
use transfers::keys;

#[repr(C)]
pub struct Transfer {
    pub to: String,
    pub name: String,
    pub amount: String,
    pub time: u64,
}
mod select {
    use super::*;
    pub fn select(ex: &Exchange, a: &Transfer) -> Selection {
        if a.name.len().min(101) == 101 {
            return Err(ActionError::TooLong(&a.name));
        }
        let index = lookup(ex, &a.name)?;
        Ok(keys(index, None, None))
    }
}
use select::select;
// Preserve the fallible selection boundary. Folding the two result
// conversions into a single match changes this probe’s code generation.
#[inline(always)]
fn action_keys<E>(selection: Result<AuxMap, E>) -> Selection
where
    ActionError: From<E>,
{
    Ok(selection?)
}

#[inline(never)]
pub fn route_29(ex: &mut Exchange, user: &User, a: &Transfer) -> ActionResultWrap {
    let mut effective;
    if let Some(override_key) = alias_override(ex, user) {
        effective = override_key;
    } else {
        effective = *user;
        let lookup = *user;
        if let Some(&alias) = ex.alias_table.get(&lookup) {
            effective = alias;
        }
    }
    if ex.prior_keys.contains(user) || ex.prior_keys.contains(&effective) {
        return ActionResultWrap::Err(ActionError::PriorKey);
    }
    let keys = match action_keys(select(ex, a)) {
        Ok(keys) => keys,
        Err(e) => return ActionResultWrap::Err(e),
    };
    if let Err(e) = check1(ex, &effective, &keys) {
        return ActionResultWrap::Err(e);
    }
    if let Err(e) = check2(ex, effective, keys, 0) {
        return ActionResultWrap::Err(e);
    }

    inner_29(a, *user, ex)
}

#[inline(never)]
pub fn inner_29(a: &Transfer, mut user: User, ex: &mut Exchange) -> ActionResultWrap {
    spot_send(a, &mut user, ex)
}
// Keep both tree users and the alias operations visible to ThinLTO.
fn main() {
    let mut ex = Exchange {
        _a: [0; 0x90],
        spot: [0; 16],
        _b: [0; 0xb78 - 0xa0],
        prior_keys: BTreeSet::new(),
        _pad1: [0; 0x3ca0 - 0xb78 - 24],
        alias_table: IndexMap::with_hasher(SipState::default()),
        tail: [0; 0x42ac - 0x3ca0 - std::mem::size_of::<IndexMap<User, User, SipState>>()],
        disabled: false,
    };
    let u = User([1; 20]);

    let mut keys = AuxMap::new();
    keys.insert(Key::Token(0));
    use_into_iter_other(keys);
    other::touch_other(&mut ex.alias_table, u);
    let _ = black_box(check2(&ex, u, AuxMap::new(), black_box(1)));

    let a = black_box(Transfer {
        to: String::new(),
        name: String::new(),
        amount: String::new(),
        time: 0,
    });
    let _ = black_box(route_29(&mut ex, &u, &a));
    black_box(inner_29 as *const ());
    black_box(crate::keys as *const ());
}

pub fn lookup(ex: &Exchange, name: &str) -> Result<usize, ActionError> {
    if ex.disabled {
        Err(ActionError::Disabled)
    } else {
        token(name, &ex.spot).ok_or_else(|| ActionError::Unknown(name.to_owned()))
    }
}
const _: () = {
    assert!(std::mem::offset_of!(Transfer, name) == 0x18);
    assert!(std::mem::offset_of!(Exchange, disabled) == 0x42ac);
    assert!(std::mem::offset_of!(Exchange, prior_keys) == 0xb78);
    assert!(std::mem::offset_of!(Exchange, alias_table) == 0x3ca0);
    assert!(std::mem::size_of::<Key>() == 16);
    assert!(std::mem::size_of::<Selection>() == 112);
    assert!(std::mem::size_of::<ActionResultWrap>() == 128);
};
