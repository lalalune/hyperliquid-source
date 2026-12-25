//! Other records of a saved state: more users of the shared MessagePack helpers. Every part is optional and only a build device.
use crate::{addr::*, bits::FixedBytes, l1_map::L1Map, time::*};
use serde::Serialize;

#[cfg(a0)] #[derive(Serialize)] pub struct A0 { pub address: Address, pub decimals: i8 }
#[cfg(a1)] #[derive(Serialize)] pub struct A1 { pub signer: H160, pub deployer: User, pub enabled: bool }
#[cfg(a2)] #[derive(Serialize)] pub struct A2 { pub limit: Option<u64>, pub disabled: bool, pub until: Option<Time> }
#[cfg(a3)] #[derive(Serialize)] pub struct A3 { pub round: Round, pub index: usize, pub rate: f64 }
#[cfg(a4)] #[derive(Serialize)] pub struct A4 { pub name: String, pub hash: FixedBytes<32>, pub user: User }
#[cfg(a5)] #[derive(Serialize)] pub enum A5 { Requested { user: User }, Linked { user: User }, Not }
#[cfg(a6)] #[derive(Serialize)] pub struct A6 { pub users: L1Map<User, (u64, bool)>, pub times: L1Map<Time, u64> }
#[cfg(a7)] #[derive(Serialize)] pub struct A7(pub Vec<(User, Option<u64>)>);

#[derive(Serialize)]
pub struct Others {
    #[cfg(a0)] pub a0: A0,
    #[cfg(a1)] pub a1: A1,
    #[cfg(a2)] pub a2: A2,
    #[cfg(a3)] pub a3: A3,
    #[cfg(a4)] pub a4: A4,
    #[cfg(a5)] pub a5: A5,
    #[cfg(a6)] pub a6: A6,
    #[cfg(a7)] pub a7: A7,
    pub last: u8,
}
