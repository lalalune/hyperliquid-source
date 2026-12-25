//! Ordinary further writers of the same three serializers.
use crate::types::*;
use serde::Serialize;
#[derive(Serialize)]
pub struct Row0 { pub user: Address, pub usd: u64, pub name0: String, pub to: Address, pub t0: u32, pub hash0: H256, pub px0: Shown }
#[derive(Serialize)]
pub struct Row1 { pub owner: Address, pub nonce: u64, pub name1: String, pub from: Address, pub t1: u32, pub hash1: H256, pub px1: Shown }
#[derive(Serialize)]
pub struct Row2 { pub sender: Address, pub amount: u64, pub name2: String, pub signer: Address, pub t2: u32, pub hash2: H256, pub px2: Shown }
#[derive(Serialize)]
pub struct Row3 { pub destination: Address, pub time: u64, pub name3: String, pub agent: Address, pub t3: u32, pub hash3: H256, pub px3: Shown }
#[derive(Serialize)]
pub struct Row4 { pub user: Address, pub fee: u64, pub name4: String, pub to: Address, pub t4: u32, pub hash4: H256, pub px4: Shown }
#[derive(Serialize)]
pub struct Row5 { pub owner: Address, pub usd: u64, pub name5: String, pub from: Address, pub t5: u32, pub hash5: H256, pub px5: Shown }
#[derive(Serialize)]
pub struct Row6 { pub sender: Address, pub nonce: u64, pub name6: String, pub signer: Address, pub t6: u32, pub hash6: H256, pub px6: Shown }
#[derive(Serialize)]
pub struct Row7 { pub destination: Address, pub amount: u64, pub name7: String, pub agent: Address, pub t7: u32, pub hash7: H256, pub px7: Shown }
#[derive(Serialize)]
pub struct Row8 { pub user: Address, pub time: u64, pub name8: String, pub to: Address, pub t8: u32, pub hash8: H256, pub px8: Shown }
#[derive(Serialize)]
pub struct Row9 { pub owner: Address, pub fee: u64, pub name9: String, pub from: Address, pub t9: u32, pub hash9: H256, pub px9: Shown }
#[derive(Serialize)]
pub struct Row10 { pub sender: Address, pub usd: u64, pub name10: String, pub signer: Address, pub t10: u32, pub hash10: H256, pub px10: Shown }
#[derive(Serialize)]
pub struct Row11 { pub destination: Address, pub nonce: u64, pub name11: String, pub agent: Address, pub t11: u32, pub hash11: H256, pub px11: Shown }
#[derive(Serialize)]
pub struct All { pub r0: Vec<Row0>, pub r1: Vec<Row1>, pub r2: Vec<Row2>, pub r3: Vec<Row3>, pub r4: Vec<Row4>, pub r5: Vec<Row5>, pub r6: Vec<Row6>, pub r7: Vec<Row7>, pub r8: Vec<Row8>, pub r9: Vec<Row9>, pub r10: Vec<Row10>, pub r11: Vec<Row11> }
pub fn pretty(a: &All) -> Option<String> { serde_json::to_string_pretty(a).ok() }
pub fn named(a: &All) -> Option<Vec<u8>> { rmp_serde::to_vec_named(a).ok() }
pub fn owned(a: &All) -> Option<Vec<u8>> { crate::owned(a) }
