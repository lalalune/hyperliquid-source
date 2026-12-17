use p20_rmp::*;

pub fn run() {
    body::<()>()
}
pub fn body<T>() {
    cases! {
        plain small H, R<5>;
        plain small U64, R<9>;
        plain small H, D<7>;
        plain small H<1>, R<23>;
        plain small U64, R<2>;
        plain small Unit, R<34>;
        plain small K<3>, H;
        plain small K<4>, K<2>;
        plain small R<4, 1>, R<2, 1>;
        plain small H, F64;
        plain small U64, F64;
        plain small K<3>, K<2>;
        plain small K<4>, H;
        plain small H<1>, K<3>;
    }
}
