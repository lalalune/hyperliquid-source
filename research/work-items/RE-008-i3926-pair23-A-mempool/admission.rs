//! #115 0x57bbfd0. Layout witness. The arrays preserve unread portions of an action.
#![forbid(unsafe_code)]
use std::collections::BTreeSet;

type Address = [u8; 20];
type Key = [u8; 32];

#[repr(C)]
pub struct Policy {
    primary: BTreeSet<Address>,
    secondary: BTreeSet<Address>,
    word: u64,
    disabled: bool,
}

#[repr(u64)]
pub enum Inner {
    First([u64; 42]),
    Last = 133,
}

pub enum Kind {
    A86,
    A87,
    A88,
    A89,
    A8a,
    A8b,
    A8c,
    A8d,
    A8e,
    A8f,
    A90,
    A91,
    A92,
    A93,
    A94,
    A95,
    A96,
    A97,
    A98,
    A99,
    Inner(Inner),
    A9b,
    A9c,
    A9d,
    A9e,
    A9f,
    Aa0,
    Aa1,
    Aa2,
    Aa3,
    Aa4,
    Aa5,
    Aa6,
    Aa7,
    Aa8,
    Aa9,
    Aaa,
    Aab,
    Aac,
    Aad,
    Aae,
    Aaf,
    Ab0,
    Ab1,
    Ab2,
    Ab3,
    Ab4,
    Ab5,
    Ab6,
    Ab7,
    Ab8,
    Ab9,
    Aba,
    Abb,
    Abc,
    Abd,
    Abe,
    Abf,
    Ac0,
    Ac1,
    Ac2(u8),
    Ac3,
    Ac4,
    Ac5,
    Ac6,
    Ac7,
    Ac8,
    Ac9,
    Aca,
    Acb,
    Acc,
    Acd,
    Ace,
    Acf,
    Ad0,
    Ad1,
    Ad2,
    Ad3,
    Ad4,
    Ad5,
    Ad6,
    Ad7,
    Ad8,
    Ad9,
    Ada,
    Adb,
    Adc([u64; 4], u64),
    Add,
    Ade,
    Adf,
    Ae0,
    Ae1,
}
#[repr(C)]
pub struct Action {
    prefix: [u64; 2],
    kind: Kind,
}
const _: () = assert!(std::mem::size_of::<Action>() == 0x168);

#[repr(C)]
pub struct Batch {
    actions: Vec<Action>,
    nonce: u64,
    broadcaster: Address,
}

pub enum Reason {
    Other([u64; 8]),
    R1,
    R2,
    R3,
    R4,
    R5,
    R6,
    R7,
    R8,
    R9,
    R10,
    R11,
    R12,
    R13,
    R14,
    R15,
    R16,
    R17,
    R18,
    R19,
    R20,
    R21,
    R22,
    R23,
    R24,
    R25,
    R26,
    R27,
    R28,
    R29,
    R30,
    R31,
    R32,
    R33,
    R34,
    R35,
    R36,
    R37,
    Unexpected(Address, Key),
    R39,
    R40,
    R41,
    R42,
    R43,
    R44,
    R45,
}

pub fn check(policy: &Policy, key: &Key, batch: &Batch) -> Result<(), Reason> {
    let actions = &batch.actions;
    if !policy.disabled && !actions.is_empty() {
        let word = policy.word;
        if actions
            .iter()
            .all(|a| matches!(a.kind, Kind::Adc(_, v) if v == word))
        {
            return Ok(());
        }
    }
    let primary = policy.primary.contains(&batch.broadcaster);
    let allowed = primary
        || (policy.secondary.contains(&batch.broadcaster.clone())
            && !actions.is_empty()
            && actions
                .iter()
                .all(|a| matches!(a.kind, Kind::Adc(..) | Kind::Add | Kind::Ac2(2))));
    if allowed {
        Ok(())
    } else {
        Err(Reason::Unexpected(batch.broadcaster, *key))
    }
}
