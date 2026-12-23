#![forbid(unsafe_code)]
use alloy_primitives::Bytes;
use alloy_sol_types::{sol_data, SolType, SolValue};
use balances::UserAddress;
use clearinghouses::Clearinghouses;
use errors::Halt;
use std::any::Any;
use std::panic::{catch_unwind, AssertUnwindSafe};
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

const MAX_INPUT_LEN: usize = 2000;
const BASE_GAS: u64 = 1000;
const GAS_PER_BYTE: u64 = 33;

#[repr(C)]
pub struct ReadContext<'a> {
    pub unread_00: u64,
    pub dexes: &'a Clearinghouses,
}

#[repr(C)]
pub struct ReadOutput {
    pub bytes: Bytes,
    pub gas_used: u64,
}
pub type ReadResult = Result<ReadOutput, Halt>;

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

trait Arguments: Sized {
    fn decode(input: &[u8]) -> alloy_sol_types::Result<Self>;
}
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
    read: impl FnOnce(A) -> Result<Vec<u8>, Halt>,
) -> ReadResult {
    let gas = match input_gas(input.len()) {
        Some(gas) if gas <= gas_limit => gas,
        _ => return Err(Halt::OutOfGas),
    };
    let Some(arguments) = decode::<A>(input) else {
        return Err(Halt::Other("Invalid input".to_string().into()));
    };
    let encoded = read(arguments)?;
    let bytes = Bytes::from(encoded.into_boxed_slice());
    let gas_used = gas + GAS_PER_BYTE * bytes.len() as u64;
    if gas_used > gas_limit {
        return Err(Halt::OutOfGas);
    }
    Ok(ReadOutput { bytes, gas_used })
}

macro_rules! reader {
    ($args:ident,$reader:ident,$ty:ty,$bits:literal) => {
        struct $args {
            user: UserAddress,
            asset: $ty,
        }
        impl Arguments for $args {
            fn decode(input: &[u8]) -> alloy_sol_types::Result<Self> {
                <(sol_data::Address, sol_data::Uint<$bits>)>::abi_decode_validate(input).map(
                    |(user, asset)| Self {
                        user: UserAddress(user.into_array()),
                        asset,
                    },
                )
            }
        }
        #[inline(never)]
        fn $reader(ctx: &ReadContext<'_>, input: &[u8], gas_limit: u64) -> ReadResult {
            run_read(input, gas_limit, |$args { user, asset }| {
                let words = position(&ctx.dexes.0, user, u64::from(asset))
                    .map_err(|msg| Halt::Other(msg.into()))?;
                Ok(words.abi_encode())
            })
        }
    };
}
reader!(Wide, read_wide, u32, 32);
reader!(Narrow, read_narrow, u16, 16);
include!("probe.rs");
