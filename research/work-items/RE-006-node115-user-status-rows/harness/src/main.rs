use std::hint::black_box;
use userrows::*;

fn main() {
    let mut out = Vec::new();
    if let Some((m, u)) = black_box(None::<(&L1Map<u64, Value>, &User)>) {
        user_rows(&mut out, m, u);
    }
    black_box(out.len());
}
