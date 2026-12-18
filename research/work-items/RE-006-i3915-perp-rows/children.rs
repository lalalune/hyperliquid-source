#[repr(C)]
struct Context<'a> {
    ids: std::slice::Iter<'a, u64>,
    book: &'a Book,
    user: &'a User,
    meta: &'a Meta,
}
#[cfg(not(test))]
unsafe extern "Rust" {
    fn kind(first: u64, second: u64) -> String;
    fn collect(ctx: Context<'_>) -> Vec<Row>;
}
#[inline(never)]
fn children(ctx: Context<'_>) -> Vec<Row> {
    unsafe { collect(ctx) }
}
