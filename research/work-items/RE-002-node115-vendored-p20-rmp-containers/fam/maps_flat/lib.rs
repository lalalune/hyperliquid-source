use p20_rmp::*;

pub fn run() {
    body::<()>()
}
pub fn body<T>() {
    cases! {
        hosts small H<1>, Flag;
        hosts small B<32>, Flag;
        hosts small String, Flag;
        hosts small H<1>, U8;
        hosts small B<32>, U8;
        hosts small String, U8;
        hosts small B<32>, K<2>;
        hosts small String, K<6>;
        hosts small B<32>, K<9>;
        hosts small String, K<1>;
        hosts small H<1>, Unit;
        hosts small Unit, K<8>;
        hosts small Unit, K<8, 1>;
        hosts small U32, R<8>;
        hosts small R<2>, U64;
        hosts small String, U64;
        hosts small String, V64;
        hosts small H<1>, Vec<R<2, 3>>;
        hosts small String, u64;
        hosts small String, U32;
        hosts small String, R<4>;
        hosts small String, Option<u64>;
        hosts small R<30>, R<8, 4>;
        hosts small U64, V64;
        hosts small U64, U64;
    }
}
