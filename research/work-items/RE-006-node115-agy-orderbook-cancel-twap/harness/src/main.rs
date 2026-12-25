#![forbid(unsafe_code)]
use std::hint::black_box;

fn main() {
    black_box(exchange::cancel_twap_exm as fn(&mut exchange::ExM, &[u8; 20], l1::OuterAsset, u64) -> Result<(), l1::L1Err>);
    black_box(exchange::cancel_twap_exl as fn(&mut exchange::ExL, &[u8; 20], l1::OuterAsset, u64) -> Result<(), l1::L1Err>);
    black_box(l1::force_push_2b8 as fn(&mut Vec<l1::OuterDiff2b8>, l1::OuterDiff2b8));
    black_box(l1::force_push_2c8 as fn(&mut Vec<l1::OuterDiff2c8>, l1::OuterDiff2c8));
}
