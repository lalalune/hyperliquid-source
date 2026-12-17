// SPDX-License-Identifier: MIT
// Independently authored; enum labels describe observed output, not recovered names.
use std::alloc::{GlobalAlloc, Layout};
struct Alloc;
#[cfg(not(test))] extern "C" { fn alloc_bytes(size: usize) -> *mut u8; fn sdallocx(p:*mut u8,n:usize,flags:i32); }
unsafe impl GlobalAlloc for Alloc {
 unsafe fn alloc(&self,l:Layout)->*mut u8 {
  #[cfg(not(test))] {alloc_bytes(l.size())}
  #[cfg(test)] {std::alloc::System.alloc(l)}
 }
 unsafe fn dealloc(&self,p:*mut u8,l:Layout) {
  #[cfg(not(test))] {sdallocx(p,l.size(),0)}
  #[cfg(test)] {std::alloc::System.dealloc(p,l)}
 }
}
#[global_allocator] static ALLOC:Alloc=Alloc;
#[repr(u64)]
#[derive(Clone,Copy)]
pub enum Kind {Limit,Market,TakeProfitMarket,TakeProfitLimit,StopMarket,StopLimit,VaultClose,SpotDustConversion,BorrowLiquidation,TwapSlice,TrailingStopMarket}
#[no_mangle]
pub fn kind_name(k:Kind)->String {
 match k {
 Kind::Limit=>"Limit".to_owned(), Kind::Market=>"Market".to_owned(),
 Kind::TakeProfitMarket=>"Take Profit Market".to_owned(), Kind::TakeProfitLimit=>"Take Profit Limit".to_owned(),
 Kind::StopMarket=>"Stop Market".to_owned(), Kind::StopLimit=>"Stop Limit".to_owned(),
 Kind::VaultClose=>"Vault Close".to_owned(), Kind::SpotDustConversion=>"Spot Dust Conversion".to_owned(),
 Kind::BorrowLiquidation=>"Borrow Liquidation".to_owned(), Kind::TwapSlice=>"Twap Slice".to_owned(),
 Kind::TrailingStopMarket=>"Trailing Stop Market".to_owned(),
 }
}
// Comparison-only definition of compiler allocation marker, no target body copied.
#[cfg(not(test))]
#[export_name="_RNvCsfLfy6EI15iL_7___rustc35___rust_no_alloc_shim_is_unstable_v2"]
pub extern "C" fn allocation_marker() {}
