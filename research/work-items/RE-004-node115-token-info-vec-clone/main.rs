// MIT. Compile-only probe for Linux x86-64 node #115: cloning the spot token list.
#![allow(dead_code)]
mod allocator;
use std::{collections::BTreeSet, hint::black_box, mem::{offset_of, size_of}, num::NonZeroI32};

macro_rules! newtypes {
    ($($name:ident($inner:ty))*) => {
        $(#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct $name($inner);)*
    };
}
newtypes! { H160([u8; 20]) Address(H160) User(Address) Wei(u64) Token(u64) Spot(u64) Decibps(u64) }

/// The 12-byte date and time of chrono 0.4.38 (`NaiveDateTime`), by layout.
#[derive(Clone, Copy)]
pub struct Time {
    ymdf: NonZeroI32,
    secs: u32,
    frac: u32,
}
#[derive(Clone)]
pub struct TokenSpec {
    name: String,
    sz_decimals: u8,
    wei_decimals: u8,
}
#[derive(Clone, Copy)]
pub struct EvmContract {
    address: Address,
    evm_extra_wei_decimals: i8,
}
#[derive(Clone)]
pub struct Annotation {
    last_update_time: Time,
    category: String,
    description: String,
    display_name: Option<String>,
    keywords: Vec<String>,
}

/// With an integer payload LLVM copies tag and payload of `seeded_usdc` as one vector; #115 copies two words.
#[cfg(not(integer))]
type SeededWord = *const u8;
#[cfg(integer)]
type SeededWord = Wei;

/// Fields in the order in which the record's serializer writes them; the memory order is the compiler's.
#[derive(Clone)]
pub struct TokenInfo {
    deployer: Option<User>,
    spec: TokenSpec,
    spots: Vec<Spot>,
    deploy_time: Time,
    deploy_gas_wei: Wei,
    deploy_gas_token: Token,
    evm_contract: Option<EvmContract>,
    full_name: Option<String>,
    seeded_usdc: Option<SeededWord>,
    non_circulating_users: BTreeSet<User>,
    deployer_trading_fee_share: Decibps,
    frozen_users: Option<BTreeSet<User>>,
    annotation: Option<Annotation>,
}

// Offsets read from the node. No attribute on the types asks for them.
const _: () = {
    assert!(size_of::<TokenInfo>() == 0x158 && offset_of!(TokenInfo, seeded_usdc) == 0);
    assert!(offset_of!(TokenInfo, frozen_users) == 0x10 && offset_of!(TokenInfo, spec) == 0x30);
    assert!(offset_of!(TokenInfo, spots) == 0x50 && offset_of!(TokenInfo, full_name) == 0x68);
    assert!(offset_of!(TokenInfo, annotation) == 0x80 && offset_of!(TokenInfo, deploy_gas_wei) == 0xf0);
    assert!(offset_of!(TokenInfo, deploy_gas_token) == 0xf8 && offset_of!(TokenInfo, non_circulating_users) == 0x100);
    assert!(offset_of!(TokenInfo, deployer_trading_fee_share) == 0x118 && offset_of!(TokenInfo, deploy_time) == 0x120);
    assert!(offset_of!(TokenInfo, evm_contract) == 0x12c && offset_of!(TokenInfo, deployer) == 0x142);
    assert!(offset_of!(Annotation, category) == 0 && offset_of!(Annotation, description) == 0x18);
    assert!(offset_of!(Annotation, keywords) == 0x30 && offset_of!(Annotation, display_name) == 0x48);
    assert!(offset_of!(Annotation, last_update_time) == 0x60);
};

/// A second by-value reader, so that the set's iterator step stays a function that its drop calls.
#[inline(never)]
fn walk(set: BTreeSet<User>) {
    for user in set {
        black_box(user);
    }
}

fn main() {
    black_box(walk as fn(_));
    black_box(<Vec<TokenInfo> as Clone>::clone as *const ());
    // Another user of the set, so that its subtree clone stays a separate function.
    black_box(<BTreeSet<User> as Clone>::clone as *const ());
}
