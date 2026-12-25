#![forbid(unsafe_code)]
use field_names::*;
use std::hint::black_box;

macro_rules! run {
    ($v:expr) => {{
        let x = black_box($v);
        let _ = black_box(named::write(&x));
        let _ = black_box(tuple::write(&x));
    }};
}

fn main() {
    run!(TotalFees([Fees(1); 8]));
    run!(TotalSpotFees([SpotFees(1); 8]));
    run!(ExpiresAfter([Some(Expiry(1)); 8]));
}
