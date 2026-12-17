use p20_rmp::*;

pub fn run() {
    body::<()>()
}
pub fn body<T>() {
    cases! {
        hosts set (U64, F64);
        hosts set (U64, U8);
        hosts set (F64, U8);
        hosts set R<9>;
        plain set (K<2>, K<3>);
        plain set (K<3>, K<2>);
        hosts set (String, String);
        hosts set (String, String, String);
        hosts set (Option<String>, Option<String>);
    }
}
