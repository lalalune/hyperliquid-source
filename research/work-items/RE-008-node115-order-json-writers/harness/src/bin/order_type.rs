//! Roots of one group of writers; see `roots.rs`.
#[path = "../roots.rs"]
mod roots;
use roots::*;
#[path = "../filler.rs"]
mod filler;
entry! {
    E0 E0C order::Other;
    E1 E1C VecDeque<W<24>>;
    E2 E2C VecDeque<W<4>>;
    E3 E3C VecDeque<(Time, OraclePxs)>;
    E4 E4C order::Trigger;
    E5 E5C order::Tpsl;
    E6 E6C String;
    E7 E7C bool;
    E8 E8C order::Tif;
}
whole! {
    W0 W0C order::Order;
    W1 W1C order::Trigger;
    W2 W2C order::A;
    W3 W3C order::B;
    W4 W4C order::C;
}
fn main() {
    std::hint::black_box([&E0, &E0C, &E1, &E1C, &E2, &E2C, &E3, &E3C, &E4, &E4C, &E5, &E5C, &E6, &E6C, &E7, &E7C, &E8, &E8C, &W0, &W0C, &W1, &W1C, &W2, &W2C, &W3, &W3C, &W4, &W4C]);
    filler::all(std::env::args().count());
}
