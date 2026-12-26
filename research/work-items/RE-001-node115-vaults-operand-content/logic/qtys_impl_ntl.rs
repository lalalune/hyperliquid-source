// Checked subtraction, `l1/src/qtys/impl_ntl.rs`.

macro_rules! sub {
    ($name:ident, $t:ty) => {
        #[allow(dead_code)]
        VIS fn $name(a: $t, b: $t) -> $t {
            match a.checked_sub(b) {
                Some(difference) => difference,
                None => {
                    report(0, std::panic::Location::caller());
                    a.saturating_sub(b)
                }
            }
        }
    };
}
//@26
sub!(ntl_sub, u64);
//@70
sub!(ntli_sub, i64);
