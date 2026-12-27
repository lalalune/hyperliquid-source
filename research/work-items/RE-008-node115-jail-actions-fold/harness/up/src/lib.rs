//! Shapes of the action types and stand-ins for the timestamp source 0x15064f0 and the signer 0x38d9c60.
//! Sizes, tags and offsets are read from the node; `CSignerAction::VoteJail` is variant 2 of the
//! action with the tag 0xc2 (src/action-wire); the other names are inferred. The stand-in bodies are not compared.
use std::hint::black_box;

pub type Address = [u8; 20];

#[derive(Clone, Copy)]
pub struct Time {
    pub day: i32,
    pub secs: u32,
    pub nanos: u32,
}

pub struct Wallet(pub [u64; 8]);

pub enum SignerAction {
    UnjailSelf,
    JailSelf,
    VoteJail(Address, Time),
}

/// 0xf0 bytes, the first word is the tag; some variants own memory.
#[repr(u64)]
pub enum Action {
    Rows(Box<[u64]>, [u64; 27]) = 0,
    Text(String) = 7,
    Signer(SignerAction) = 0xc2,
    Other(u8) = 0xc3,
}

pub struct Params<'a> {
    pub nonce: Option<u64>,
    pub action: Action,
    pub wallet: &'a Wallet,
    pub vault: Option<Address>,
    pub mainnet: bool,
}

pub struct Signed {
    pub deadline: Option<u64>,
    pub action: Action,
    pub sig: [u64; 9],
    pub nonce: u64,
    pub vault: Option<Address>,
    pub more: u8,
}

const _: () = assert!(size_of::<Action>() == 0xf0 && size_of::<Signed>() == 0x168);

/// Stand-in for 0x15064f0.
#[inline(never)]
pub fn next_nonce() -> u64 {
    if black_box(false) {
        panic!()
    }
    black_box(7)
}

/// Stand-in for 0x38d9c60.
#[inline(never)]
pub fn sign(p: Params<'_>) -> Signed {
    if black_box(false) {
        panic!()
    }
    Signed { deadline: p.nonce, nonce: 1, vault: p.vault, more: p.mainnet as u8, sig: [p.wallet.0[0]; 9], action: p.action }
}

fn sign_with(nonce: Option<u64>, action: Action, wallet: &Wallet, vault: Option<Address>, mainnet: bool) -> Signed {
    sign(Params { nonce, action, wallet, vault, mainnet })
}

/// The action is built before the timestamp is taken and moved once more into the inner call.
pub fn sign_now<T: Into<Action>>(wallet: &Wallet, mainnet: bool, action: T) -> Signed {
    let action = action.into();
    let nonce = next_nonce();
    sign_with(Some(nonce), action, wallet, None, mainnet)
}
