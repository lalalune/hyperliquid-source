use rethp::*;
use std::hint::black_box;

pub fn run() {
    if let Some(v) = black_box(None::<EvmBlock>) {
        let _ = black_box(serde_json::to_vec_pretty(black_box(&v)));
    }
    println!("{} {}", std::mem::size_of::<Transaction>(), std::mem::size_of::<TransactionSigned>());
}
