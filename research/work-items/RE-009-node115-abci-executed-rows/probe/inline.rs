//! The same result glue with the row glue inlined, in one codegen unit.
include!("types.rs");

fn main() {
    use std::hint::black_box as b;
    b(std::ptr::drop_in_place::<Result<Executed, Error>> as unsafe fn(_));
}
