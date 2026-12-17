// SPDX-License-Identifier: MIT
use std::fmt::{self, Write};
#[repr(C)]
pub struct WriterContext<'a> { pub writer: &'a mut dyn Write }
pub trait Expected: Sync { fn expecting(&self, context: &mut WriterContext<'_>) -> fmt::Result; }
pub struct DepositPrune;
impl Expected for DepositPrune {
    fn expecting(&self, context: &mut WriterContext<'_>) -> fmt::Result {
        context.writer.write_str("struct variant VoteGlobalAction::SetFinishedDepositVotePruneDuration")
    }
}
#[no_mangle]
pub static DEPOSIT_PRUNE: &dyn Expected = &DepositPrune;
#[cfg(test)] mod tests {
 use super::*;
 struct Sink { limit: usize, calls: usize, output: String }
 impl Write for Sink { fn write_str(&mut self, text: &str) -> fmt::Result {
   self.calls += 1; if text.len()>self.limit { return Err(fmt::Error); }
   self.output.push_str(text); Ok(())
 }}
 #[test] fn writer_boundaries() {
  let expected="struct variant VoteGlobalAction::SetFinishedDepositVotePruneDuration";
  for limit in [0,1,expected.len()-1,expected.len(),expected.len()+1,usize::MAX] {
   let mut sink=Sink{limit,calls:0,output:String::new()};
   let result=DEPOSIT_PRUNE.expecting(&mut WriterContext{writer:&mut sink});
   assert_eq!(result.is_ok(),limit>=expected.len()); assert_eq!(sink.calls,1);
   assert_eq!(sink.output,if result.is_ok(){expected}else{""});
  }
 }
 #[test] fn visitor_layout() { assert_eq!(std::mem::size_of::<DepositPrune>(),0); assert_eq!(std::mem::align_of::<DepositPrune>(),1); }
}
