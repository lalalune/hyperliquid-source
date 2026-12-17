//! Instances of the l1/src/utils.rs decoder, one per CoreWriter argument tuple. `d_<address>` names the node 115 function.
use alloy_primitives::Address;
use alloy_sol_types::sol_data::{Address as A, Bool, Uint};
use alloy_sol_types::SolType;
use std::any::Any;
use std::hint::black_box as keep;
use std::panic::{catch_unwind, AssertUnwindSafe};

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

/// Decode untrusted input: an ABI error and a panic both become `None`.
/// No inline attribute: forcing it changes the stack frames of every decoder.
fn abi_decode<T>(decode: impl FnOnce() -> alloy_sol_types::Result<T>) -> Option<T> {
    match catch_unwind(AssertUnwindSafe(decode)) {
        Ok(result) => result.ok(),
        Err(payload) => {
            node_base::argument_summary();
            panic_message(payload);
            None
        }
    }
}

/// `0x3897200`, shared with a read precompile in the node.
#[inline(never)]
fn decode_u64(input: &[u8]) -> alloy_sol_types::Result<(u64,)> {
    <(Uint<64>,)>::abi_decode_validate(input)
}

/// Actions 4 and 5.
#[inline(never)]
fn d_38d3880(input: &[u8]) -> Option<(u64,)> {
    abi_decode(|| decode_u64(input))
}

macro_rules! decoders {
    ($($action:literal $name:ident: $sol:ty => $rust:ty;)+) => {
        $(#[doc = concat!("Action ", $action, ".")]
        #[inline(never)]
        fn $name(input: &[u8]) -> Option<$rust> {
            abi_decode(|| <$sol>::abi_decode_sequence_validate(input))
        })+
        pub fn run() {
            let input = keep(&[0u8; 64][..]);
            $(keep($name(input));)+
            keep(d_38d3880(input));
            keep(decode_u64(input)).ok();
        }
    };
}

decoders! {
    17 d_38d3990: (Uint<8>, Uint<32>, Uint<32>, Uint<64>) => (u8, u32, u32, u64);
    1 d_38d3eb0: (Uint<32>, Bool, Uint<64>, Uint<64>, Bool, Uint<8>, Uint<128>)
        => (u32, bool, u64, u64, bool, u8, u128);
    3 d_38d47b0: (A, Uint<64>, Bool) => (Address, u64, bool);
    8 d_38d4f10: (Uint<64>, Uint<8>, Uint<64>) => (u64, u8, u64);
    7 d_38d5490: (Uint<64>, Bool) => (u64, bool);
    13 d_38d5860: (A, A, Uint<32>, Uint<32>, Uint<64>, Uint<64>) => (Address, Address, u32, u32, u64, u64);
    2 d_38d5f60: (A, Bool, Uint<64>) => (Address, bool, u64);
    6 d_38d6550: (A, Uint<64>, Uint<64>) => (Address, u64, u64);
    16 d_38d6b30: (A, Uint<8>) => (Address, u8);
    12 d_38d6ed0: (Uint<64>, A) => (u64, Address);
    15 d_38d7280: (Uint<8>, Uint<64>, Uint<64>) => (u8, u64, u64);
    11 d_38d7830: (Uint<32>, Uint<128>) => (u32, u128);
    10 d_38d7ba0: (Uint<32>, Uint<64>) => (u32, u64);
}
