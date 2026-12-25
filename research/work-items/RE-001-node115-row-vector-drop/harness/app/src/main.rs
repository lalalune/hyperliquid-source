//! Takes the address of every function of `rows`, so that all are compiled. Never linked or run.
fn main() {
    let functions = [
        rows::drop_rows as *const (),
        rows::drop_boxed as *const (),
        rows::sum as *const (),
        rows::check as *const (),
        rows::side::mix as *const (),
        #[cfg(not(neg_no_vector_code))]
        (rows::grow as *const ()),
        #[cfg(not(neg_no_vector_code))]
        (rows::trim as *const ()),
    ];
    std::hint::black_box(functions);
}
