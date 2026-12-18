use p20_rmp::*;

pub fn run() {
    body::<()>()
}
pub fn body<T>() {
    cases! {
        hosts small RH<1>, R<6, 1>;
        hosts small R<4, 2>, R<1, 1>;
        hosts small U64, RB<1, 1>;
        hosts small U64, Flag;
        hosts small RB<32, 1>, Unit;
        hosts small U64, R<9, 1>;
        plain small RH, U64;
        plain small R<3, 1>, U64;
        plain small R<4, 1>, U64;
        plain small U64, R<2, 1>;
        plain small U64, RH;
        hosts small RH<1>, R<8, 1>;
        hosts small RH<1>, R<8, 2>;
        plain small RH, R<5, 1>;
        plain small U64, R<9, 2>;
        plain small RH, D<7, 1>;
        plain small RH<1>, R<23, 1>;
        plain small Unit, R<34, 1>;
    }
}
