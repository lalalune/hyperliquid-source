//! Independently written source for the EVM deposit log filter of node #115 (`0x42100c0`).
#![forbid(unsafe_code)]

mod l1_map;
use alloy_primitives::{address, Address, Log, B256, U256};
use alloy_sol_types::sol_data::{Address as A, Uint};
use alloy_sol_types::{Result, SolEvent, SolType};
use amounts::scaled;
use events::{Received, Transfer};
use l1_map::L1Map;
use std::hint::black_box as keep;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod events {
    alloy_sol_types::sol! {
        event Received(address indexed user, uint256 amount);
        event Transfer(address indexed from, address indexed to, uint256 value);
    }
}

const NATIVE: Address = address!("2222222222222222222222222222222222222222");
const NATIVE_EXPONENT: i8 = 10;

#[derive(Clone, Copy)]
pub struct Linked {
    token: u64,
    exponent: i8,
}

pub struct Deposit {
    hash: B256,
    token: u64,
    amount: u64,
    user: Address,
}

/// The address that stands for a spot token on the EVM side.
fn system_address(token: u64, native: Option<u64>) -> Address {
    let bytes = if Some(token) == native {
        [0x22; 20]
    } else {
        let number = token.to_be_bytes();
        let mut bytes = [0; 20];
        bytes[0] = 0x20;
        bytes[12..].copy_from_slice(&number);
        bytes
    };
    Address::new(bytes)
}

#[inline(never)]
pub fn deposit(
    log: &Log,
    tokens: &L1Map<Address, Linked>,
    native: &Option<u64>,
    hash: &B256,
) -> Option<Deposit> {
    if log.address == NATIVE {
        match Received::decode_log_validate(log) {
            Ok(received) => {
                let Received { user, amount } = received.data;
                if amount != U256::ZERO {
                    if let Some(token) = *native {
                        return scaled(token, NATIVE_EXPONENT, amount).map(|amount| {
                            let mut deposit = Deposit { user, hash: B256::ZERO, token, amount };
                            deposit.hash = *hash;
                            deposit
                        });
                    }
                }
            }
            Err(_error) => {}
        }
    }
    let Linked { token, exponent } = *tokens.get(&log.address)?;
    let transfer = match Transfer::decode_log_validate(log) {
        Ok(transfer) => Some(transfer.data),
        Err(error) => {
            drop(error);
            None
        }
    };
    let transfer = transfer?;
    if transfer.to != system_address(token, *native) {
        return None;
    }
    scaled(token, exponent, transfer.value).map(|amount| Deposit { user: transfer.from, hash: *hash, token, amount })
}

// Argument decoders next to the event decoders in the node; they place the decoders in another unit.
#[inline(never)]
fn decode_u32(input: &[u8]) -> Result<(u32,)> {
    <(Uint<32>,)>::abi_decode_validate(input)
}
#[inline(never)]
fn decode_address_u64(input: &[u8]) -> Result<(Address, u64)> {
    <(A, Uint<64>)>::abi_decode_validate(input)
}
#[inline(never)]
fn decode_u64(input: &[u8]) -> Result<(u64,)> {
    <(Uint<64>,)>::abi_decode_validate(input)
}
/// Second user of the map search, so that it stays a function of its own.
#[inline(never)]
fn linked(tokens: &L1Map<Address, Linked>, contract: &Address) -> bool {
    tokens.get(contract).is_some()
}

fn main() {
    let input = keep(&[0u8; 64][..]);
    let _ = keep(decode_u32(input));
    let _ = keep(decode_address_u64(input));
    let _ = keep(decode_u64(input));
    keep(linked as fn(&L1Map<Address, Linked>, &Address) -> bool);
    let tokens = L1Map::Small(Default::default());
    let log = Log::default();
    let read = keep(deposit as fn(&Log, &L1Map<Address, Linked>, &Option<u64>, &B256) -> Option<Deposit>);
    if let Some(d) = read(keep(&log), keep(&tokens), keep(&Some(150)), &B256::ZERO) {
        keep((d.hash, d.token, d.amount, d.user));
    }
    keep(L1Map::<Address, Linked>::Large(Default::default()));
}
