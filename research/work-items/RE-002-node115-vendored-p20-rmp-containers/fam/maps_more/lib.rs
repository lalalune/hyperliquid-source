use p20_rmp::*;

pub fn run() {
    body::<()>()
}
pub fn body<T>() {
    cases! {
        hosts small H<1>, K<6>;
        hosts small B<32>, K<1>;
        hosts small U64, K<8>;
        hosts small U64, Flag;
        hosts small H<1>, K<8, 1>;
        hosts small U64, K<9>;
        hosts small B<32>, Unit;
    }
}
