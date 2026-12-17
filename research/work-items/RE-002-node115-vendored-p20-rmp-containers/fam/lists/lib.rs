use p20_rmp::*;

pub fn run() {
    body::<()>()
}
pub fn body<T>() {
    cases! {
        plain list (U64, K<2>);
        plain list (U64, V64, u64);
        plain list (K<1>, u64, u64);
        plain list (U64, U64);
        plain list (u64, R<11>);
        plain list (H, R<26>);
        plain list (K<2>, H);
        plain list (K<3>, U64);
        hosts list (U64, V64);
        hosts list (U64, K<3>);
        hosts list (H, R<17>);
        hosts list (U8, R<8>);
        hosts list (U8, U64);
        hosts list (U64, U64);
        hosts list (H, K<3>);
        hosts list (H, U64);
    }
}
