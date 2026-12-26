//! Records of the exchange state that rmp-serde reads, under the names that the texts of the target give. Project-authored, MIT.
use serde::{de::DeserializeOwned, Deserialize};
use std::{collections::{BTreeMap, VecDeque}, fs::File, hint::black_box, io::{BufReader, Cursor}};
mod alloc;

/// The stored form of a set of nonces; the reader checks that the nonces ascend (l1/src/nonce_set.rs:141 in the target).
#[derive(Deserialize)] pub struct NonceSetDe(pub VecDeque<u64>);
#[derive(Deserialize)] #[serde(from = "NonceSetDe")] pub struct NonceSet(pub VecDeque<u64>);
impl From<NonceSetDe> for NonceSet {
    fn from(NonceSetDe(nonces): NonceSetDe) -> Self {
        assert!(nonces.iter().is_sorted_by(|a, b| a < b), "nonce invariant");
        Self(nonces)
    }
}
/// The stored form of the four rates of a fee tier: the type of the bodies that three nonce rows carried.
#[derive(Deserialize)] pub struct FeeRateMapSerde(pub [f64; 4]);
#[derive(Deserialize)] #[serde(from = "FeeRateMapSerde")] pub struct FeeRateMap { pub a: f64, pub b: f64, pub c: f64, pub d: f64 }
impl From<FeeRateMapSerde> for FeeRateMap {
    fn from(FeeRateMapSerde([a, b, c, d]): FeeRateMapSerde) -> Self { FeeRateMap { a, b, c, d } }
}

#[derive(Deserialize)] pub struct Boms(pub f64);
#[derive(Deserialize)] pub struct Discount(pub f64);
#[derive(Deserialize)] pub struct MmFees { pub maker_fraction_cutoff: f64, pub add: f64 }
#[derive(Deserialize)] pub struct StakeDiscount { pub boms: Boms, pub discount: Discount }

/// The configuration of an alert: one field, whose name the reader compares byte by byte.
#[derive(Deserialize)] pub struct AlertConfig { pub bucket_limit_mult_threshold: usize }

#[derive(Deserialize)] pub struct Holder { pub a: BTreeMap<u64, NonceSet>, pub b: Vec<NonceSet>, #[serde(default)] pub o: Option<NonceSet> }
#[derive(Deserialize)] pub struct Rates { pub a: BTreeMap<u64, FeeRateMap>, pub b: Vec<FeeRateMap>, #[serde(default)] pub o: Option<FeeRateMap> }
#[derive(Deserialize)] pub struct Tiers { pub m: Vec<MmFees>, pub s: Vec<StakeDiscount>, pub f: MmFees, pub d: StakeDiscount }

fn read<T: DeserializeOwned>(raw: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<T>(raw)));
    drop(black_box(rmp_serde::from_read::<_, T>(Cursor::new(raw))));
    if let Ok(f) = File::open("/dev/null") { drop(black_box(rmp_serde::from_read::<_, T>(BufReader::new(f)))); }
}

fn main() {
    let raw = black_box(&[0x80u8][..]);
    read::<NonceSet>(raw); read::<Vec<NonceSet>>(raw); read::<([u8; 20], NonceSet)>(raw); read::<Vec<([u8; 20], NonceSet)>>(raw); read::<Holder>(raw);
    read::<FeeRateMap>(raw); read::<Vec<FeeRateMap>>(raw); read::<Rates>(raw);
    read::<MmFees>(raw); read::<StakeDiscount>(raw); read::<Tiers>(raw);
    read::<AlertConfig>(raw); read::<Vec<AlertConfig>>(raw);
}
