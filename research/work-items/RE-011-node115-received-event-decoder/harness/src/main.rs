//! Clean-room source for three node #115 address read precompiles.
#![forbid(unsafe_code)]
use alloy_primitives::{Address, Bytes};
use alloy_sol_types::{sol_data, SolType, SolValue};
use indexmap::IndexMap;
use node_state::{Delegations, Dex, UserAddress, UserRow, Users};
use std::any::Any;
use std::borrow::Cow;
use std::collections::hash_map::RandomState;
use std::hint::black_box as keep;
use std::panic::{catch_unwind, AssertUnwindSafe};
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

const MAX_INPUT_LEN: usize = 2000;
const BASE_GAS: u64 = 1000;
const GAS_PER_BYTE: u64 = 33;

/// Only the named offsets are observed: 0x08, 0x20 and 0x40.
#[repr(C)]
pub struct ReadContext<'a> {
    pub unread_00: u64,
    pub dexes: &'a Vec<Dex>,
    pub unread_10: [u64; 2],
    pub delegations: &'a Delegations,
    pub unread_28: [u64; 3],
    pub users: &'a Users,
}

#[repr(C)]
pub struct ReadOutput {
    pub bytes: Bytes,
    pub gas_used: u64,
}

pub enum ReadError {
    OutOfGas,
    Unresolved,
    Other(Cow<'static, str>),
}
pub type ReadResult = Result<ReadOutput, ReadError>;

/// Stand-in for the node error: tag 0x156, 112 bytes and 16-byte alignment are
/// observed (vtable `0x648c5f8`). The other variants only give it drop glue.
#[derive(Debug)]
#[repr(u16)]
pub enum NodeError {
    Text(String) = 1,
    Boxed(Box<(String, NodeError)>) = 2,
    Pair(String, String) = 3,
    List(Vec<NodeError>) = 4,
    Wide([u128; 6]) = 5,
    MissingIndex = 0x156,
}
const _: () = assert!(size_of::<NodeError>() == 112 && align_of::<NodeError>() == 16);

fn input_gas(len: usize) -> Option<u64> {
    if len > MAX_INPUT_LEN {
        None
    } else {
        Some(BASE_GAS + GAS_PER_BYTE * len as u64)
    }
}

/// Stand-in: only the signature of `0x452a890` is modelled.
#[inline(never)]
fn panic_message(payload: Box<dyn Any + Send>) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        text.to_string()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        "Box<dyn Any>".to_string()
    }
}

/// One argument type per callback, each decoded as the Solidity tuple `(address)`.
trait Arguments: Sized {
    fn decode(input: &[u8]) -> alloy_sol_types::Result<Self>;
}

macro_rules! user_arguments {
    ($($name:ident),*) => {$(
        struct $name {
            user: UserAddress,
        }
        impl Arguments for $name {
            fn decode(input: &[u8]) -> alloy_sol_types::Result<Self> {
                <(sol_data::Address,)>::abi_decode_validate(input)
                    .map(|(user,): (Address,)| Self { user: UserAddress(user.into_array()) })
            }
        }
    )*};
}
user_arguments!(CoreUserExists, Withdrawable, DelegatorSummary);

#[inline]
fn decode<A: Arguments>(input: &[u8]) -> Option<A> {
    match catch_unwind(AssertUnwindSafe(|| A::decode(input))) {
        Ok(result) => result.ok(),
        Err(payload) => {
            node_state::argument_summary();
            panic_message(payload);
            None
        }
    }
}

#[inline(always)]
fn run_read<A: Arguments>(
    input: &[u8],
    gas_limit: u64,
    read: impl FnOnce(A) -> Result<Vec<u8>, ReadError>,
) -> ReadResult {
    let gas = match input_gas(input.len()) {
        Some(gas) if gas <= gas_limit => gas,
        _ => return Err(ReadError::OutOfGas),
    };
    let arguments = match decode::<A>(input) {
        Some(arguments) => arguments,
        None => return Err(ReadError::Other("Invalid input".to_string().into())),
    };
    let encoded = read(arguments)?;
    let bytes = Bytes::from(encoded.into_boxed_slice());
    let gas_used = gas + GAS_PER_BYTE * bytes.len() as u64;
    if gas_used > gas_limit {
        return Err(ReadError::OutOfGas);
    }
    Ok(ReadOutput { bytes, gas_used })
}

/// `0x0810`: whether the users map holds the address.
#[inline(never)]
fn core_user_exists(ctx: &ReadContext<'_>, input: &[u8], gas_limit: u64) -> ReadResult {
    run_read(input, gas_limit, |arguments: CoreUserExists| {
        let user = arguments.user;
        Ok(ctx.users.contains_key(&user).abi_encode())
    })
}

/// `0x0803`: one `u64` read from the first DEX for the address.
#[inline(never)]
fn withdrawable(ctx: &ReadContext<'_>, input: &[u8], gas_limit: u64) -> ReadResult {
    run_read(input, gas_limit, |arguments: Withdrawable| {
        let user = arguments.user;
        let dex = ctx.dexes.first().ok_or(NodeError::MissingIndex).unwrap();
        Ok(node_state::withdrawable(dex, &user).abi_encode())
    })
}

/// `0x0805`: four `u64` words of the delegator summary.
#[inline(never)]
fn delegator_summary(ctx: &ReadContext<'_>, input: &[u8], gas_limit: u64) -> ReadResult {
    run_read(input, gas_limit, |arguments: DelegatorSummary| {
        let user = arguments.user;
        Ok(node_state::delegator_summary(ctx.delegations, &user)
            .words
            .abi_encode())
    })
}

// Other address maps share the hash and index bodies in the node.
#[inline(never)]
fn unrelated_lookup(map: &IndexMap<UserAddress, u64, RandomState>, key: &UserAddress) -> bool {
    map.contains_key(key)
}
#[inline(never)]
fn unrelated_insert(map: &mut IndexMap<UserAddress, u32, RandomState>, key: UserAddress) {
    map.insert(key, 1);
}
#[inline(never)]
fn insert_user(map: &mut Users, key: UserAddress, row: UserRow) {
    map.insert(key, row);
}
#[inline(never)]
fn user_field(map: &Users, key: &UserAddress) -> Option<u64> {
    map.get(key).map(|row| row.unread[3])
}

alloy_sol_types::sol! {
    event Received(address indexed user, uint256 amount);
}
use alloy_primitives::{B256, Log};
use alloy_sol_types::SolEvent;
#[inline(never)]
pub fn rcv_caller1(log: &Log) -> Option<(alloy_primitives::Address, alloy_primitives::U256)> {
    if log.address != alloy_primitives::address!("2222222222222222222222222222222222222222") { return None; }
    match Received::decode_log_data(&log.data) { Ok(r) => Some((r.user, r.amount)), Err(e) => { keep(&e); None } }
}
#[inline(never)]
pub fn rcv_caller2(log: &Log) -> Option<alloy_primitives::U256> {
    Received::decode_log_data(&log.data).ok().map(|r| r.amount)
}
#[inline(never)]
pub fn rcv_caller3(log: &Log) -> bool {
    keep(Received::decode_log_data(&log.data)).is_ok()
}

#[inline(never)]
pub fn rcv_slice(topics: &[alloy_primitives::B256], data: &[u8]) -> alloy_sol_types::Result<Received> {
    Received::decode_raw_log(topics.iter(), data)
}

fn main() {
    keep(rcv_slice as fn(&[alloy_primitives::B256], &[u8]) -> _);
    keep(events::received as fn(&alloy_primitives::Log) -> _); keep(events::received_amount as fn(&alloy_primitives::Log) -> _);
    keep(rcv_caller1 as fn(&Log) -> _); keep(rcv_caller2 as fn(&Log) -> _); keep(rcv_caller3 as fn(&Log) -> bool);
    type Read = fn(&ReadContext<'_>, &[u8], u64) -> ReadResult;
    for read in [core_user_exists as Read, withdrawable, delegator_summary] {
        keep(read);
    }
    keep(unrelated_lookup as fn(&IndexMap<UserAddress, u64, RandomState>, &UserAddress) -> bool);
    keep(unrelated_insert as fn(&mut IndexMap<UserAddress, u32, RandomState>, UserAddress));
    keep(insert_user as fn(&mut Users, UserAddress, UserRow));
    keep(user_field as fn(&Users, &UserAddress) -> Option<u64>);
}
