use l1_shared_decimal_w2_dep::{succeeded, Dec16};
use l1_shared_decimal_w2_lib::decimal_scaler_w2;

fn main() {
    std::hint::black_box(succeeded(std::hint::black_box(Ok(()))));
    let f = std::hint::black_box(
        decimal_scaler_w2 as fn(&Dec16, u8) -> Result<u64, l1_shared_decimal_w2_dep::Err112>,
    );
    let dec = Dec16([0; 4]);
    println!("{}", f(&dec, 6).is_ok());
}
