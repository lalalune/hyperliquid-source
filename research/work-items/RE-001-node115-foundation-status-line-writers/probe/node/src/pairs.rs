//! Line writers whose record is a tuple. The elements are stand-ins with the target's layout.
use base::{
    records::{put, renew, Liner, Writer},
    to_hex,
};
use chrono::NaiveDateTime;
use serde::{Serialize, Serializer};

/// Stand-in for the block that 0x5af62f0 writes.
#[derive(Serialize)]
pub struct Block {
    pub block: String,
    pub receipts: Vec<u64>,
    pub system_txs: Vec<u64>,
}

/// 0x5b57620.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Place {
    pub block_number: u64,
    pub index: u64,
}

/// Stand-in for the fill that 0x514c900 writes.
#[derive(Serialize)]
pub struct Fill {
    pub coin: String,
    pub time: u64,
}

/// Stand-in for the text form at 0x4e2d7f0.
pub struct Hash(pub [u8; 32]);

impl Serialize for Hash {
    fn serialize<S: Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        let mut text = [0; 66];
        to.serialize_str(to_hex(&mut text, &self.0, false))
    }
}

pub struct Address(pub [u8; 20]);

impl Serialize for Address {
    #[inline]
    fn serialize<S: Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        let mut text = [0; 42];
        to.serialize_str(to_hex(&mut text, &self.0, false))
    }
}

/// Stand-in for the status that 0x2e13c40 writes. Only its size and alignment reach the line writer.
#[derive(Serialize)]
pub struct Status {
    pub height: u64,
    pub round: u64,
}

/// Stand-in for the signed actions that 0x5a80250 writes.
#[derive(Serialize)]
pub struct Signed {
    pub signer: String,
    pub nonce: u64,
}

macro_rules! lines {
    ($($address:literal $name:ident: $record:ty;)*) => { $(
        #[doc = $address]
        #[inline(never)]
        pub fn $name(liner: &mut Liner, now: &NaiveDateTime, record: fn() -> $record) {
            put(liner, now, &record());
        }
    )* };
}

lines! {
    "0x50e39e0" timed: (NaiveDateTime, &'static Block);
    "0x50e4c70" numbered: ((), u64, &'static Block);
    "0x50e32a0" placed: (Hash, (), &'static Place);
    "0x50dfa20" counted: (Hash, (), &'static u64);
    "0x50e5300" filled: (Address, Fill);
    "0x25ef620" status: (NaiveDateTime, Status);
    "0x50e6760" signed: (NaiveDateTime, Signed);
}

/// Other users of the elements' serializers.
#[inline(never)]
pub fn others(writer: &mut Writer, block: &Block, place: &Place, hash: &Hash, fill: &Fill) {
    if let Some(liner) = &mut writer.liner {
        renew(liner, block);
        renew(liner, &(block, 1u64));
        renew(liner, place);
        renew(liner, &(place, 1u64));
        renew(liner, hash);
        renew(liner, &(hash, 1u64));
        renew(liner, fill);
        renew(liner, &(fill, 1u64));
    }
}

/// Other users of the two new elements' serializers, as `others` does for the first five.
#[inline(never)]
pub fn others2(writer: &mut Writer, status: &Status, signed: &Signed) {
    if let Some(liner) = &mut writer.liner {
        renew(liner, status);
        renew(liner, &(status, 1u64));
        renew(liner, signed);
        renew(liner, &(signed, 1u64));
    }
}
