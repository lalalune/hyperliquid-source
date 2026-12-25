//! JSON and buffered-content forms of three bridge types. Project-authored, MIT. Type, variant and key names are texts of the target.
use primitive_types::H160;
use serde::{Deserialize, Serialize};
use std::{fs::File, hint::black_box, io::BufWriter};
mod alloc;

#[derive(Serialize, Deserialize)] pub struct BridgeEpoch(pub u64);
#[derive(Serialize, Deserialize)] pub struct Nonce(pub u64);

/// `BridgeEpoch` below an internally tagged enum: serde reads it from buffered content.
#[derive(Deserialize)]
#[serde(tag = "type")]
pub enum Action {
    A { e: BridgeEpoch, n: Nonce },
    B { e: BridgeEpoch, f: Option<BridgeEpoch>, n: Option<Nonce> },
    C { w: Vec<BridgeEpoch>, n: Vec<Nonce> },
}

/// Key of the withdrawal trackers.
#[derive(Serialize)] pub struct UserAndNonce { #[serde(rename = "u")] pub user: H160, #[serde(rename = "n")] pub nonce: Nonce }

/// How the bridge moves its deposits: two amounts for one of the ways.
#[derive(Serialize, Deserialize)]
pub enum UsdcRouting {
    #[serde(rename = "b")] Bridge2,
    #[serde(rename = "c")] PreferCctp { i: u64, a: u64 },
}
/// The record that holds it is read from a list and from a map with a defaulted field, as in `Bridge2`.
#[derive(Serialize, Deserialize)]
pub struct Holder { pub r: UsdcRouting, #[serde(default)] pub q: Option<UsdcRouting> }

/// Payload of the withdrawal trackers and the record of a deposit: more records with an address and a number, so that their writers are shared.
#[derive(Serialize)] pub struct WithdrawalVote { pub destination: H160, pub usd: u64 }
#[derive(Serialize)] pub struct DepositVote { pub user: H160, pub usd: u64 }

/// The two JSON writers that the node gives its state records to.
fn written<T: Serialize>() {
    black_box((|x: &T| serde_json::to_vec_pretty(x)) as fn(&T) -> serde_json::Result<Vec<u8>>);
    black_box((|x: &T, f: File| serde_json::to_writer_pretty(BufWriter::new(f), x)) as fn(&T, File) -> serde_json::Result<()>);
}

fn main() {
    let input = black_box(String::from("{}"));
    let _ = black_box(serde_json::from_slice::<Action>(input.as_bytes()));
    let _ = black_box(serde_json::from_str::<Holder>(&input));
    let _ = black_box(serde_json::from_str::<Vec<UsdcRouting>>(&input));
    written::<UserAndNonce>();
    written::<Vec<(UserAndNonce, WithdrawalVote)>>();
    written::<WithdrawalVote>();
    written::<DepositVote>();
    written::<(H160, u64)>();
    written::<Holder>();
    written::<Vec<UsdcRouting>>();
}
