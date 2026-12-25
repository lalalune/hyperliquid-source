//! JSON readers of fixed-size byte strings, from a string, a slice and a reader.
use alloy_primitives::{Address, FixedBytes, B256};
use serde_json::{from_reader, from_slice, from_str};
use std::hint::black_box;

#[path = "../others.rs"]
mod others;

#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

macro_rules! readers {
    ($(mod $module:ident { $($name:ident: $read:ident::<$t:ty>($json:ty);)* })*) => {
        $(mod $module {
            use super::*;
            $(#[inline(never)]
            pub fn $name(json: $json) -> bool {
                $read(json).map(|_: $t| ()).is_ok()
            })*
        })*
        fn all() {
            $($(black_box($module::$name as fn($json) -> bool);)*)*
        }
    };
}

readers! {
    mod slice {
        b256: from_slice::<B256>(&[u8]);
    }
    mod slices {
        bytes_256: from_slice::<FixedBytes<256>>(&[u8]);
        address: from_slice::<Address>(&[u8]);
        bytes_8: from_slice::<FixedBytes<8>>(&[u8]);
    }
    mod text {
        b256: from_str::<B256>(&str);
    }
    mod texts {
        bytes_256: from_str::<FixedBytes<256>>(&str);
        address: from_str::<Address>(&str);
        bytes_8: from_str::<FixedBytes<8>>(&str);
    }
    mod stream {
        b256: from_reader::<B256>(&[u8]);
    }
}

fn main() {
    others::read();
    all();
}
