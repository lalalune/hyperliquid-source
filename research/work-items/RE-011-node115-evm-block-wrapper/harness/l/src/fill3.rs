use alloy_primitives::Address;
use serde::Serialize;
use std::collections::BTreeMap;
#[derive(Serialize)]
pub struct S3_0 { pub f30a: Option<u64>, pub f30b: String, pub f30c: i64, pub f30d: String, pub f30e: String, pub f30f: Vec<String>, pub f30g: String }
#[derive(Serialize)]
pub struct S3_1 { pub f31a: Option<Address>, pub f31b: Address, pub f31c: Option<u64>, pub f31d: u64 }
#[derive(Serialize)]
pub struct S3_2 { pub f32a: Vec<u64>, pub f32b: Address, pub f32c: Vec<u64> }
#[derive(Serialize)]
pub struct S3_3 { pub f33a: i64, pub f33b: Option<u64>, pub f33c: Address, pub f33d: Option<u64> }
#[derive(Serialize)]
pub struct S3_4 { pub f34a: u32, pub f34b: String, pub f34c: u32, pub f34d: String, pub f34e: Address }
#[derive(Serialize)]
pub struct S3_5 { pub f35a: Option<u64>, pub f35b: String, pub f35c: Address, pub f35d: i64 }
#[derive(Serialize)]
pub struct S3_6 { pub f36a: u64, pub f36b: Address, pub f36c: Vec<S3_5>, pub f36d: Option<u64>, pub f36e: Vec<S3_5>, pub f36f: u32, pub f36g: Vec<S3_5> }
#[derive(Serialize)]
pub struct S3_7 { pub f37a: Vec<String>, pub f37b: String, pub f37c: Address }
#[derive(Serialize)]
pub struct S3_8 { pub f38a: Vec<String>, pub f38b: Vec<S3_7>, pub f38c: Option<u64>, pub f38d: u32 }
#[derive(Serialize)]
pub struct S3_9 { pub f39a: Address, pub f39b: Vec<String>, pub f39c: u32, pub f39d: bool, pub f39e: bool, pub f39f: bool }
#[derive(Serialize)]
pub struct S3_10 { pub f310a: bool, pub f310b: i64, pub f310c: Address }
#[derive(Serialize)]
pub struct S3_11 { pub f311a: i64, pub f311b: i64, pub f311c: Address, pub f311d: Vec<S3_10> }
#[derive(Serialize)]
pub struct S3_12 { pub f312a: bool, pub f312b: Option<Address>, pub f312c: Option<Address>, pub f312d: bool, pub f312e: u64 }
#[derive(Serialize)]
pub struct S3_13 { pub f313a: Vec<S3_12>, pub f313b: u32, pub f313c: Option<Address> }
#[derive(Serialize)]
pub struct All { pub a0: BTreeMap<String, S3_0>, pub a1: BTreeMap<String, S3_1>, pub a2: BTreeMap<String, S3_2>, pub a3: BTreeMap<String, S3_3>, pub a4: BTreeMap<String, S3_4>, pub a5: BTreeMap<String, S3_5>, pub a6: BTreeMap<String, S3_6>, pub a7: BTreeMap<String, S3_7>, pub a8: BTreeMap<String, S3_8>, pub a9: BTreeMap<String, S3_9>, pub a10: BTreeMap<String, S3_10>, pub a11: BTreeMap<String, S3_11>, pub a12: BTreeMap<String, S3_12>, pub a13: BTreeMap<String, S3_13> }
