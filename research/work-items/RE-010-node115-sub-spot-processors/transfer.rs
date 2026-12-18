mod other;

use indexmap::IndexMap;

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

use std::mem::MaybeUninit;

#[cfg(recording)]
const MAP: usize = 0x4810;
#[cfg(not(recording))]
const MAP: usize = 0x3ca0;

#[repr(C)]
pub struct State {
    prefix: [u8; MAP],
    map: IndexMap<User, User, SipState>,
}
#[repr(C)]
pub struct Action {
    token: String,
    amount: String,
    sub: User,
    deposit: bool,
}
type Pair = (User, User);
// Partial layout. Long's extra word models a stale address, never dereferenced.
#[repr(u16)]
pub enum Error {
    Small = 0,
    Invalid(Pair) = 0xe9,
    Long(MaybeUninit<*const String>) = 0x158,
    Large([u128; 6]) = 417,
}
type Reply = Result<(), Error>;

#[cfg(not(test))]
mod spot {
    use super::*;
    extern "Rust" {
        fn boundary(
            s: &mut State,
            from: &User,
            to: &User,
            token: &str,
            amount: &String,
            mode: Option<u64>,
        ) -> Reply;
    }
    // Out-of-line ABI boundary only. Never linked to or run against the node.
    #[inline(never)]
    pub fn submit(
        s: &mut State,
        from: &User,
        to: &User,
        token: &str,
        amount: &String,
        mode: Option<u64>,
    ) -> Reply {
        unsafe { boundary(s, from, to, token, amount, mode) }
    }
}

mod check {
    use super::*;
    pub fn length(x: &String) -> Result<&String, Error> {
        if x.len() < 101 {
            // Layout hint for the two-way branch.
            std::hint::cold_path();
            Ok(x)
        } else {
            Err(Error::Long(MaybeUninit::new(x)))
        }
    }
}

#[no_mangle]
pub fn transfer(s: &mut State, user: &User, a: &Action) -> Reply {
    let mut pair = MaybeUninit::<Pair>::uninit();
    let owned;
    {
        let sub = a.sub;
        let (x, y) = if a.deposit {
            (user, &sub)
        } else {
            (&sub, user)
        };
        let from = *x;
        let to = *y;
        owned = resolve(s, user, &sub, &from, to, &mut pair);
    }
    // SAFETY: resolve initializes both fields on every normal return.
    if !owned {
        return Err(Error::Invalid(unsafe { pair.assume_init() }));
    }
    let pair = unsafe { pair.assume_init_ref() };
    let token = check::length(&a.token)?;
    let amount = amount(&a.amount)?;
    spot::submit(s, &pair.0, &pair.1, token, amount, None)
}
fn main() {
    black_box((transfer as *const (), other::touch_other as *const ()));
}
fn amount(x: &String) -> Result<&String, Error> {
    if x.len() <= 100 {
        Ok(x)
    } else {
        Err(Error::Long(MaybeUninit::uninit()))
    }
}

mod solve {
    use super::*;
    #[inline(always)]
    fn set(p: &mut MaybeUninit<Pair>, from: &User, to: User) {
        // SAFETY: aligned, writable tuple storage. Form no references to uninitialized fields.
        unsafe {
            std::ptr::addr_of_mut!((*p.as_mut_ptr()).0).write(*from);
            std::ptr::addr_of_mut!((*p.as_mut_ptr()).1).write(to);
        }
    }
    #[inline(always)]
    pub fn resolve(
        s: &State,
        user: &User,
        sub: &User,
        from: &User,
        to: User,
        p: &mut MaybeUninit<Pair>,
    ) -> bool {
        if s.map.get(sub).copied() != Some(*user) {
            set(p, from, to);
            return false;
        }
        set(p, from, to);
        true
    }
}
use solve::resolve;

#[cfg(test)]
mod spot;
