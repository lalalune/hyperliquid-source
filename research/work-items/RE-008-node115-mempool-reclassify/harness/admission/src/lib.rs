//! Transactions of the mempool and the rule that says whose transactions a proposer may include.
#![allow(dead_code)]
use std::collections::BTreeSet;
use std::sync::Arc;

pub type Address = [u8; 20];
/// A hash is cloned, never copied implicitly.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hash(pub [u8; 32]);

/// Kinds with a payload that the node reads, inside an enum with the same discriminants.
#[repr(u64)]
pub enum Inner {
    First([u64; 42]),
    Last = 133,
}

#[rustfmt::skip]
pub enum Kind {
    A86, A87, A88, A89, A8a, A8b, A8c, A8d, A8e, A8f, A90, A91, A92, A93, A94, A95, A96, A97, A98, A99,
    Inner(Inner),
    A9b, A9c, A9d, A9e, A9f, Aa0, Aa1, Aa2, Aa3, Aa4, Aa5, Aa6, Aa7, Aa8, Aa9, Aaa, Aab, Aac, Aad, Aae, Aaf,
    Ab0, Ab1, Ab2, Ab3, Ab4, Ab5, Ab6, Ab7, Ab8, Ab9, Aba, Abb, Abc, Abd, Abe, Abf, Ac0, Ac1, Ac2(u8), Ac3,
    Ac4, Ac5, Ac6, Ac7, Ac8, Ac9, Aca, Acb, Acc, Acd, Ace, Acf, Ad0, Ad1, Ad2, Ad3, Ad4, Ad5, Ad6, Ad7, Ad8,
    Ad9, Ada, Adb, Adc([u64; 4], u64), Add, Ade, Adf, Ae0, Ae1,
}

/// Stands for the drop glue of an action, which may unwind.
pub struct Owned(pub u64);
impl Drop for Owned {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(std::hint::black_box(self.0) != 1);
    }
}

#[repr(C)]
pub struct Action {
    owned: Owned,
    prefix: u64,
    kind: Kind,
}
const _: () = assert!(size_of::<Action>() == 0x168);

#[repr(C)]
pub struct Signed {
    pub actions: Vec<Action>,
    pub nonce: u64,
    pub user: Address,
}

/// Signed actions of one user. The shared part is dropped first.
pub struct Batch {
    shared: Arc<Vec<u8>>,
    pub signed: Signed,
    size: u64,
}
const _: () = {
    assert!(size_of::<Batch>() == 72);
    assert!(std::mem::offset_of!(Batch, signed) == 0);
    assert!(std::mem::offset_of!(Batch, shared) == 56);
};

#[rustfmt::skip]
pub enum Reason {
    Other([u64; 8]), R1, R2, R3, R4, R5, R6, R7, R8, R9, R10, R11, R12, R13, R14, R15,
    TwoTexts(String, String), R17, R18, Text(String), R20, R21, R22, R23, R24, R25, R26, R27, R28, R29, R30, R31,
    OtherText(String), R33, R34, R35, R36, R37,
    BadUser(Address, Hash),
    UsedNonce(Hash, Hash),
    R40, R41, R42, R43, R44, R45,
}
const _: () = assert!(size_of::<Reason>() == 72);

#[repr(C)]
pub struct Policy {
    primary: BTreeSet<Address>,
    secondary: BTreeSet<Address>,
    word: u64,
    disabled: bool,
}

impl Policy {
    /// 0x57bbfd0
    pub fn check(&self, hash: &Hash, signed: &Signed) -> Result<(), Reason> {
        let actions = &signed.actions;
        if !self.disabled && !actions.is_empty() {
            let word = self.word;
            if actions.iter().all(|a| matches!(a.kind, Kind::Adc(_, v) if v == word)) {
                return Ok(());
            }
        }
        let primary = self.primary.contains(&signed.user);
        let allowed = primary
            || (self.secondary.contains(&signed.user.clone())
                && !actions.is_empty()
                && actions.iter().all(|a| matches!(a.kind, Kind::Adc(..) | Kind::Add | Kind::Ac2(2))));
        if allowed { Ok(()) } else { Err(Reason::BadUser(signed.user, hash.clone())) }
    }
}
