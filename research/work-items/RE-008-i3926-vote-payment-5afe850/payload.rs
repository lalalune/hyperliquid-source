#![forbid(unsafe_code)]
use base_l1map::to_hex_raw;
use rmp_serde::config::{DefaultConfig, StructMapConfig};
use serde::{Serialize, Serializer};
use std::{fs::File, hint::black_box, io::BufWriter};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

struct AccountBytes([u8; 20]);

impl Serialize for AccountBytes {
    fn serialize<S: Serializer>(&self, writer: S) -> Result<S::Ok, S::Error> {
        let mut buf = [0; 42];
        writer.serialize_str(to_hex_raw(&mut buf, &self.0, false))
    }
}

#[derive(Serialize)]
struct Address(AccountBytes);

#[derive(Serialize)]
struct VotePayment {
    destination: Address,
    usd: u64,
}

fn main() {
    type Config = StructMapConfig<DefaultConfig>;
    type Buffer = rmp_serde::Serializer<&'static mut BufWriter<File>, Config>;
    type Vector = rmp_serde::Serializer<Vec<u8>, Config>;
    black_box(
        VotePayment::serialize::<&'static mut Buffer>
            as fn(&VotePayment, &'static mut Buffer) -> Result<(), _>,
    );
    black_box(
        VotePayment::serialize::<&'static mut Vector>
            as fn(&VotePayment, &'static mut Vector) -> Result<(), _>,
    );
    black_box(
        <&'static mut Buffer as Serializer>::serialize_newtype_struct::<AccountBytes>
            as fn(&'static mut Buffer, &'static str, &AccountBytes) -> Result<(), _>,
    );
    black_box(
        <&'static mut Vector as Serializer>::serialize_newtype_struct::<AccountBytes>
            as fn(&'static mut Vector, &'static str, &AccountBytes) -> Result<(), _>,
    );
}
