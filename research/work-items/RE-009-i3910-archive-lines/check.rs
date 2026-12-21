#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[no_mangle]
pub fn opaque(_: *const u8) {
    panic!("unexpected sampling path")
}
#[test]
fn layout() {
    payload::cases::layout();
}
#[test]
fn output() {
    node::diag::cases::exercise();
}
#[test]
fn missing() {
    payload::cases::supplied_hash();
}
