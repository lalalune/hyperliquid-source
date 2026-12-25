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

struct Address(AccountBytes);
#[inline(never)]
fn named<S: Serializer>(writer: S, name: &'static str, bytes: &AccountBytes) -> Result<S::Ok, S::Error> {
    writer.serialize_newtype_struct(name, bytes)
}
impl Serialize for Address {
    fn serialize<S: Serializer>(&self, writer: S) -> Result<S::Ok, S::Error> {
        named(writer, "Address", &self.0)
    }
}
#[derive(Serialize)]
struct Wei(u64);
#[derive(Serialize)]
struct Round(u64);
#[derive(Serialize)]
struct Nonce(u64);


#[derive(Serialize)]
struct VotePayment {
    user: Address,
    usd: u64,
}

#[derive(Serialize)]
struct Withdrawal {
    user: Address,
    wei: Wei,
}

#[derive(Serialize)]
struct RetiredSigner {
    validator: Address,
    last_epoch_round: Round,
}

#[derive(Serialize)]
struct UserNonce {
    u: Address,
    n: Nonce,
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
        Withdrawal::serialize::<&'static mut Vector>
            as fn(&Withdrawal, &'static mut Vector) -> Result<(), _>,
    );
    black_box(
        RetiredSigner::serialize::<&'static mut Vector>
            as fn(&RetiredSigner, &'static mut Vector) -> Result<(), _>,
    );
    black_box(
        UserNonce::serialize::<&'static mut Vector>
            as fn(&UserNonce, &'static mut Vector) -> Result<(), _>,
    );
    black_box(
        <&'static mut Buffer as Serializer>::serialize_newtype_struct::<AccountBytes>
            as fn(&'static mut Buffer, &'static str, &AccountBytes) -> Result<(), _>,
    );
    black_box(
        named::<&'static mut Vector>
            as fn(&'static mut Vector, &'static str, &AccountBytes) -> Result<(), _>,
    );
}
