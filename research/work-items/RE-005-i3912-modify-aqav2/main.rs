use serde::{__private229::de::ContentDeserializer, Deserialize};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type D<'a> = ContentDeserializer<'a, rmp_serde::decode::Error>;
#[derive(Deserialize)]
pub struct User(Address);
mod vote_global {
    #[derive(PartialEq, Eq, PartialOrd, Ord, serde::Deserialize)]
    pub struct Token(pub usize);
    #[derive(serde::Deserialize)]
    pub struct PerpCoin(pub String);
    #[derive(serde::Deserialize)]
    pub struct TokenName(pub String);
}
mod types {
    use super::bytes;
    #[derive(serde::Deserialize)]
    pub struct Address(pub bytes::H160);
    pub enum L1Map<K, V> {
        Ring(std::collections::VecDeque<(K, V)>),
        Tree(std::collections::BTreeMap<K, V>),
    }
}
mod bytes;
mod decode;
mod outcome;
mod unvalidated;
use outcome::OutcomeDeployOperation;
use types::Address;
use unvalidated::*;
use vote_global::*;
#[derive(Deserialize)]
pub struct DecimalString(String);
type Decimal = Unvalidated<DecimalString>;
// VOTE_ENUM
type Mp = rmp_serde::Deserializer<rmp_serde::decode::ReadRefReader<'static, [u8]>>;
type FileMp =
    rmp_serde::Deserializer<rmp_serde::decode::ReadReader<std::io::BufReader<std::fs::File>>>;
fn main() {
    std::hint::black_box(usize::deserialize::<D> as fn(_) -> _);
    std::hint::black_box(ValidatorL1VoteAction::deserialize::<&mut Mp> as fn(_) -> _);
    std::hint::black_box(ValidatorL1VoteAction::deserialize::<&mut FileMp> as fn(_) -> _);
    std::hint::black_box(Address::deserialize::<D> as fn(_) -> _);
    std::hint::black_box(
        <rmp_serde::decode::Error as serde::de::Error>::unknown_field as fn(_, _) -> _,
    );
    std::hint::black_box(ValidatorL1VoteAction::deserialize::<D> as fn(_) -> _);
}
