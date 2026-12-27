// SPDX-License-Identifier: MIT
//! RE-010 #3924. Linux x86-64 #115, arm 75.
#![forbid(unsafe_code)]
#![allow(dead_code, unexpected_cfgs)]
#[cfg(not(test))]
use boundary::{parse_recipient, token_index};
use boundary::{Address, Encoding, Error, Tokens};
use bytes::Bytes;
use std::fmt;
use std::hint::black_box;
use std::mem::{offset_of, size_of};
#[cfg(test)]
mod cases;
#[cfg(test)]
use cases::{commit, parse_recipient, prepare, token_index};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

const DISABLED: usize = if cfg!(recording) { 0x4e1c } else { 0x42ac };

#[repr(C)]
pub struct Exchange {
    prefix: [u8; 0x80],
    special: Option<usize>,
    tokens: Tokens,
    reserved: [u8; DISABLED - 0x90 - size_of::<Tokens>()],
    disabled: bool,
}

#[derive(Clone, Copy)]
pub enum Chain {
    Mainnet,
    Testnet,
    Local,
}

#[derive(Clone)]
pub struct Text(String);
impl Text {
    fn checked(&self) -> Result<&String, Error> {
        (self.0.len() > 100)
            .then_some(Error::LongText(&self.0))
            .map_or(Ok(&self.0), Err)
    }
}

#[derive(Clone)]
pub struct Data(Bytes);
impl Data {
    fn checked(&self) -> Result<&Bytes, Error> {
        if self.0.len() > 1024 {
            Err(Error::LongData(&self.0))
        } else {
            Ok(&self.0)
        }
    }
}

#[derive(Clone)]
pub struct Action {
    signature_chain_id: [u64; 4],
    chain: Chain,
    token: Text,
    amount: Text,
    source_dex: Text,
    recipient: Text,
    encoding: Encoding,
    destination_chain: u32,
    gas: u64,
    data: Data,
    nonce: u64,
}

#[derive(Clone)]
struct SendAsset {
    signature_chain_id: [u64; 4],
    chain: Chain,
    destination: Text,
    source_dex: Text,
    destination_dex: Text,
    token: Text,
    amount: Text,
    from_sub: Text,
    nonce: u64,
}

#[repr(C)]
struct Payload {
    data: Bytes,
    recipient: [u8; 32],
    gas: u64,
    nonce: u64,
    destination_chain: u32,
}

#[repr(C)]
struct Transfer {
    source_dex: Option<usize>,
    destination_dex: Option<usize>,
    token: usize,
    amount: u64,
    evm: Option<Payload>,
    destination: Address,
    source: Option<Address>,
}

struct Destination(Address);
impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.0)
    }
}

impl Exchange {
    fn token(&self, name: &str) -> Result<usize, Error> {
        if self.disabled {
            return Err(Error::Disabled);
        }
        token_index(name, &self.tokens).ok_or_else(|| Error::Unknown(name.to_owned()))
    }

    fn destination(&self, index: usize) -> Destination {
        if Some(index) == self.special {
            Destination(Address([0x22; 20]))
        } else {
            let suffix = index.to_be_bytes();
            let mut addr = [0u8; 20];
            addr[0] = 0x20;
            addr[12..].copy_from_slice(&suffix);
            Destination(Address(addr))
        }
    }
}

#[cfg(not(test))]
#[inline(never)]
fn prepare(
    ex: &Exchange,
    names: [&String; 6],
    mut evm: Option<Payload>,
) -> Result<Transfer, Error> {
    black_box((ex, names, &mut evm));
    black_box(Err(Error::First))
}

#[cfg(not(test))]
#[inline(never)]
fn commit(
    ex: &mut Exchange,
    user: &Address,
    mut tx: Transfer,
    nonce: Option<u64>,
) -> Result<(), Error> {
    black_box((ex, user, &mut tx, nonce));
    black_box(Ok(()))
}

#[cfg_attr(central, inline(always))]
#[cfg_attr(not(central), inline(never))]
fn copy_action(action: &Action) -> Action {
    action.clone()
}

#[inline(never)]
pub fn send_to_evm(ex: &mut Exchange, user: &Address, action: &Action) -> Result<(), Error> {
    let Action {
        signature_chain_id,
        chain,
        token,
        amount,
        source_dex,
        recipient,
        encoding,
        destination_chain,
        gas,
        data,
        nonce,
    } = copy_action(action);
    let index = ex.token(token.checked()?)?;
    let asset = SendAsset {
        signature_chain_id,
        chain,
        destination: Text(ex.destination(index).to_string()),
        source_dex,
        destination_dex: Text("spot".to_owned()),
        token,
        amount,
        from_sub: Text(String::new()),
        nonce,
    };
    // Scope the borrowed asset separately from the recipient and payload.
    // This keeps submission cleanup distinct from parser cleanup.
    let submission;
    let recipient = parse_recipient(recipient.checked()?, encoding)?;
    let gas = if gas < 0x0ccc_cccc_cccc_cccc {
        Ok(gas)
    } else {
        Err(Error::Overflow(gas))
    }?;
    if gas > 1_000_000 {
        return Err(Error::GasLimit);
    }
    let payload = Payload {
        recipient,
        gas,
        destination_chain,
        data: data.checked()?.clone(),
        nonce,
    };
    submission = std::borrow::Cow::Borrowed(&asset);
    let asset = &submission;
    let names = [
        &asset.destination.0,
        &asset.source_dex.0,
        &asset.destination_dex.0,
        &asset.token.0,
        &asset.amount.0,
        &asset.from_sub.0,
    ];
    let prepared = prepare(ex, names, Some(payload))?;
    commit(ex, user, prepared, Some(nonce))
}

const _: () = {
    assert!(size_of::<Action>() == 184);
    assert!(offset_of!(Action, token) == 0x00);
    assert!(offset_of!(Action, amount) == 0x18);
    assert!(offset_of!(Action, source_dex) == 0x30);
    assert!(offset_of!(Action, recipient) == 0x48);
    assert!(offset_of!(Action, gas) == 0xa0);
    assert!(offset_of!(Action, destination_chain) == 0xb0);
    assert!(offset_of!(Action, chain) == 0xb5);
    assert!(offset_of!(Action, data) == 0x60);
    assert!(offset_of!(Action, signature_chain_id) == 0x80);
    assert!(offset_of!(Action, nonce) == 0xa8);
    assert!(offset_of!(Action, encoding) == 0xb4);
    assert!(size_of::<SendAsset>() == 192);
    assert!(offset_of!(SendAsset, token) == 0x48);
    assert!(offset_of!(SendAsset, destination) == 0);
    assert!(offset_of!(SendAsset, source_dex) == 24);
    assert!(offset_of!(SendAsset, destination_dex) == 48);
    assert!(offset_of!(SendAsset, amount) == 96);
    assert!(offset_of!(SendAsset, from_sub) == 120);
    assert!(offset_of!(SendAsset, signature_chain_id) == 144);
    assert!(offset_of!(SendAsset, nonce) == 176);
    assert!(offset_of!(SendAsset, chain) == 184);
    assert!(offset_of!(Payload, data) == 0);
    assert!(offset_of!(Payload, recipient) == 32);
    assert!(offset_of!(Payload, gas) == 64);
    assert!(offset_of!(Payload, nonce) == 72);
    assert!(offset_of!(Payload, destination_chain) == 80);
    assert!(offset_of!(Transfer, evm) == 48);
    assert!(offset_of!(Transfer, destination) == 136);
    assert!(offset_of!(Transfer, source) == 156);
    assert!(offset_of!(Exchange, tokens) == 144);
    assert!(offset_of!(Exchange, special) == 128);
    assert!(size_of::<Transfer>() == 184);
    assert!(size_of::<Result<Transfer, Error>>() == 192);
    assert!(size_of::<Error>() == 112);
    assert!(size_of::<Option<Payload>>() == 88);
    assert!(offset_of!(Exchange, disabled) == DISABLED);
};

fn main() {
    black_box(send_to_evm as *const ());
    black_box(commit as *const ());
    black_box(prepare as *const ());
}
