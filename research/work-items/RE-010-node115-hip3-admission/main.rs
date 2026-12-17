//! RE-010 #3924. Central HIP-3 liquidator transfer. Object comparison only.
include!("user.rs");

#[repr(C)]
pub struct Exchange {
    pub _a: [u8; 0x90],
    pub spot: [u8; 16],
    pub _b: [u8; 0x7c0 - 0xa0],
    pub dexes: [u8; 16],
    pub _c: [u8; 0xb78 - 0x7d0],
    pub prior_keys: BTreeSet<User>,
    pub _pad1: [u8; 0x3ca0 - 0xb78 - 24],
    pub alias_table: IndexMap<User, User, SipState>,
}

// A 24-byte ordered set, consumed by the second check.
type AuxMap = BTreeSet<Key>;

#[repr(u16)]
pub enum ActionError {
    DuplicateVault(User) = 0,
    TooLong(*const String) = 0x158,
    PriorKey = 0x120,
    Opaque([std::mem::MaybeUninit<u128>; 6]) = 417,
}

#[repr(C)]
pub struct Dex {
    pub pad: [u8; 0x50],
    pub index: usize,
}

unsafe extern "Rust" {
    safe fn dex<'a>(dexes: &'a [u8; 16], name: &str) -> Result<&'a Dex, ActionError>;
}
// Project the shared result ABI and out-of-line call boundaries from
// arm 29. The class check consumes the set even on a returned error.
include!("admission.rs");

include!("keys.rs");
use AdmissionKey as Key;
#[inline(never)]
fn insert_key(keys: &mut AuxMap, key: Key) {
    keys.insert(key);
}

type Selection = Result<AuxMap, ActionError>;

#[derive(Clone)]
#[repr(C)]
pub struct Transfer {
    name: String,
    ntl: u64,
    deposit: bool,
}

mod select {
    use super::*;
    pub fn select(ex: &Exchange, a: &Transfer) -> Selection {
        if a.name.len().min(101) == 101 {
            return Err(ActionError::TooLong(&a.name));
        }
        let index = dex(&ex.dexes, &a.name).map(|v| v.index)?;
        let mut keys = AuxMap::new();
        insert_key(&mut keys, Key::Dex(index));
        Ok(keys)
    }
}
use select::select;
#[inline(never)]
pub fn route_82(ex: &mut Exchange, user: &User, a: &Transfer) -> ActionResultWrap {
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
    let keys = select(ex, a)?;
    check1(ex, &effective, &keys)?;
    check2(ex, effective, keys, 0)?;

    inner_82(a, *user, ex)
}

#[inline(never)]
pub fn inner_82(a: &Transfer, mut user: User, ex: &mut Exchange) -> ActionResultWrap {
    transfer(a, &mut user, ex)
}
fn main() {
    let mut ex = Exchange {
        _a: [0; 0x90],
        spot: [0; 16],
        _b: [0; 0x7c0 - 0xa0],
        dexes: [0; 16],
        _c: [0; 0xb78 - 0x7d0],
        prior_keys: BTreeSet::new(),
        _pad1: [0; 0x3ca0 - 0xb78 - 24],
        alias_table: IndexMap::with_hasher(SipState::default()),
    };
    let u = User([1; 20]);

    let mut keys = AuxMap::new();
    keys.insert(Key::Token(0));
    use_into_iter_other(keys);
    other::touch_other(&mut ex.alias_table, u);
    let _ = black_box(check2(&ex, u, AuxMap::new(), black_box(1)));

    let a = black_box(Transfer {
        name: String::new(),
        ntl: 0,
        deposit: false,
    });
    let _ = black_box(route_82(&mut ex, &u, &a));
    black_box(inner_82 as *const ());
}

const _: () = {
    assert!(std::mem::offset_of!(Dex, index) == 0x50);
    assert!(std::mem::offset_of!(Exchange, dexes) == 0x7c0);
    assert!(std::mem::offset_of!(Exchange, prior_keys) == 0xb78);
    assert!(std::mem::offset_of!(Exchange, alias_table) == 0x3ca0);
    assert!(std::mem::size_of::<Key>() == 16);
    assert!(std::mem::size_of::<Selection>() == 112);
    assert!(std::mem::size_of::<ActionResultWrap>() == 128);
};
