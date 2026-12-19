use node115_alt_trading_action_serialize::payloads::SetGlobalAction;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<SetGlobalAction> as unsafe fn(*mut SetGlobalAction));
}
