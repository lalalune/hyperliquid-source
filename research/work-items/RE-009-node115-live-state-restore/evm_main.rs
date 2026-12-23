use alt_evm_decode::restore::*;
use std::{hint::black_box, sync::Arc};
#[no_mangle] #[inline(never)] pub fn evm_restore_tables(hub: Arc<Hub>, row: &Checkpoint, mode: u32) -> Tables { println!("{} {} {mode}", hub.0, row.0); Tables { marker: Some(hub.0), rest: [hub.0; 0x1b10 / 8] } }
pub fn run(b: &[u8]) {
    let e: HyperEvm = rmp_serde::from_slice(b).unwrap();
    black_box(&restore(e, Checkpoint(format!("{b:?}")), OwnedHome([b.len() as u64; 6])));
}
