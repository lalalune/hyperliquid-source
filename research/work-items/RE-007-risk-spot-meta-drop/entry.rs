use state::*;
use state::spot_evm::*;
use state::trackers::*;
use std::collections::{btree_map,VecDeque};
use std::hint::black_box;
fn main(){
 macro_rules! drop_fn {($ty:ty)=>{black_box(std::ptr::drop_in_place::<$ty> as *const ())}}
 macro_rules! next_fn {($k:ty,$v:ty)=>{black_box(btree_map::IntoIter::<$k,$v>::next as *const ())}}
 drop_fn!(SpotMeta);
 drop_fn!(TokenInfo);
 { drop_fn!(VecDeque<(TokenName,User)>); next_fn!(TokenName,User); }
 { next_fn!(Token,UsdcPx); next_fn!(Token,Time); }
 next_fn!(TokenId,Token);
 next_fn!(Token,QuoteTokenStatus);
}
