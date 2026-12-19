use core::fmt::Write;
pub mod block_reader;
pub mod db_home;
pub mod db_hub;
pub mod owned_db_home;
pub mod rocks_db;
#[inline(never)] pub fn t0(o: &mut String, a: u64) { let _ = write!(o, "Failed to convert property value to string: {}", a); }
#[inline(never)] pub fn t1(o: &mut String, a: u64) { let _ = write!(o, "Tokio spawn_blocking join: {}", a); }
#[inline(never)] pub fn t2(o: &mut String, a: u64) { let _ = write!(o, "dhs/{}", a); }
#[inline(never)] pub fn t3(o: &mut String, a: u64) { let _ = write!(o, "IO error while reading marker: {}", a); }
#[inline(never)] pub fn t4(o: &mut String, a: u64) { let _ = write!(o, "checkpoint outer dir does not exist {}", a); }
#[inline(never)] pub fn t5(o: &mut String, a: u64) { let _ = write!(o, "Failed to convert property name to CString: {}", a); }
#[inline(never)] pub fn t6(o: &mut String, a: u64) { let _ = write!(o, "IO error while reading data: {}", a); }
#[inline(never)] pub fn t7(o: &mut String, a: u64) { let _ = write!(o, "no checkpoints to load: {}", a); }
#[inline(never)] pub fn t8(o: &mut String, a: u64) { let _ = write!(o, "pruning old evm state checkpoints: n_keep={}, first={}, last={}", a, a, a); }
#[inline(never)] pub fn t9(o: &mut String, a: u64) { let _ = write!(o, "serialize data model is invalid: {}", a); }
#[inline(never)] pub fn t10(o: &mut String, a: u64) { let _ = write!(o, "unable to load any current checkpoint from {} {}", a, a); }
#[inline(never)] pub fn t11(o: &mut String, a: u64) { let _ = write!(o, "{}/evm_db_hub_slow", a); }
#[inline(never)] pub fn t12(o: &mut String, a: u64) { let _ = write!(o, "uncategorized error: {}", a); }
#[inline(never)] pub fn t13(o: &mut String, a: u64) { let _ = write!(o, "could not deserialize db value: {}", a); }
#[inline(never)] pub fn t14(o: &mut String, a: u64) { let _ = write!(o, "{} BlockReader::block", a); }
#[inline(never)] pub fn t15(o: &mut String, a: u64) { let _ = write!(o, "{}/evm_db_hub_fast", a); }
#[inline(never)] pub fn t16(o: &mut String, a: u64) { let _ = write!(o, "invalid block height: {}", a); }
#[inline(never)] pub fn t17(o: &mut String, a: u64) { let _ = write!(o, "string found to be invalid utf8: {}", a); }
#[inline(never)] pub fn t18(o: &mut String, a: u64) { let _ = write!(o, "{}/CHECKPOINT_COMPLETE_{}", a, a); }
#[inline(never)] pub fn t19(o: &mut String, a: u64) { let _ = write!(o, "{}/hyperliquid_data/db_hub", a); }
#[inline(never)] pub fn t20(o: &mut String, a: u64) { let _ = write!(o, "invalid value write: {}", a); }
#[inline(never)] pub fn t21(o: &mut String, a: u64) { let _ = write!(o, "rocks db error: {}", a); }
#[inline(never)] pub fn t22(o: &mut String, a: u64) { let _ = write!(o, "OwnedDbDir invalid dir {}", a); }
#[inline(never)] pub fn t23(o: &mut String, a: u64) { let _ = write!(o, "array had incorrect length, expected {}", a); }
#[inline(never)] pub fn t24(o: &mut String, a: u64) { let _ = write!(o, "{}/CHECKPOINT_COMPLETE", a); }
#[inline(never)] pub fn t25(o: &mut String, a: u64) { let _ = write!(o, "{}/hyperliquid_data", a); }
#[inline(never)] pub fn t26(o: &mut String, a: u64) { let _ = write!(o, "db_home contains db_bundle in path: {}", a); }
#[inline(never)] pub fn t27(o: &mut String, a: u64) { let _ = write!(o, "wrong msgpack marker {}", a); }
#[inline(never)] pub fn t28(o: &mut String, a: u64) { let _ = write!(o, "More than {} archived blocks queried in one day", a); }
