use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[no_mangle]
pub extern "C" fn hl_run(p: *const u8, n: usize) {
    let buf = unsafe { std::slice::from_raw_parts(p, n) };
    hl_node115_revm_w18_lib::exercise_all(buf);
}
