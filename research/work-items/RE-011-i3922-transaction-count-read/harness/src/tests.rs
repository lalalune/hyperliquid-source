use super::*;
use std::mem::offset_of;
fn fixture(result: Result<Option<Account>, DbError>, tracked: bool) -> Lock {
 Lock { prefix:[0;5], tracking:tracked.then(||Tracking {samples:[0;30],writer:AtomicU64::new(1),origin:Instant::now()}), rest:[0;174],sample:false,enabled:false,
 inner:RwLock::new(State {opaque:[0;138],chain:Box::new(Chain {prefix:[0;0x1c98],table:Table {result}}),tail:[0;3]}) }
}
#[test]
fn layout() {
 assert_eq!(offset_of!(Lock,inner),0x6a8);
 assert_eq!(offset_of!(Lock,enabled),0xb20);
 assert_eq!(offset_of!(State,chain)+offset_of!(Lock,inner)+8,0xb00);
 assert_eq!(offset_of!(Chain,table),0x1c98);
 assert_eq!(offset_of!(Account,nonce),0x40);
}
#[test]
fn nonce_boundaries_and_absence() {
 for tracked in [false,true] {
  for n in [0,1,u64::MAX] {
   let l=fixture(Ok(Some(Account {hash:[9;32],balance:[7;4],nonce:n})),tracked);
   assert_eq!(transaction_count(Capture {lock:&l,address:&[0;20],site:&[0;3]}),n);
   assert!(l.inner.try_write().is_some());
  }
  let l=fixture(Ok(None),tracked);
  assert_eq!(transaction_count(Capture {lock:&l,address:&[0;20],site:&[0;3]}),0);
 }
}
#[test]
fn every_error_projects_to_zero() {
 let errors=[DbError::Empty(1),DbError::Missing(2),DbError::Other(anyhow::anyhow!("fixture")),DbError::Backend("backend".into()),DbError::Decode("decode".into())];
 for e in errors {assert_eq!(project(Err(e)),0);}
 let l=fixture(Err(DbError::Backend("fixture".into())),false);
 assert_eq!(transaction_count(Capture {lock:&l,address:&[0;20],site:&[0;3]}),0);
 assert!(l.inner.try_write().is_some());
}
#[test]
fn lookup_unwind_releases_guard() {
 for tracked in [false,true] {
  let l=fixture(Ok(None),tracked);
  assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(||transaction_count(Capture {lock:&l,address:&[255;20],site:&[0;3]}))).is_err());
  assert!(l.inner.try_write().is_some());
 }
}
