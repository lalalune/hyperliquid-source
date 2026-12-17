use p20_rmp::*;

pub fn run() {
    body::<()>()
}
pub fn body<T>() {
    cases! {
        plain pairs u8, U64;
        plain pairs U8, U64;
        plain pairs u64, U64;
        hosts pairs u8, u64;
        plain pairs String, R<3>;
    }
}
