#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(u32)]
pub enum Flag {
    A,
    B,
}
#[repr(C)]
pub struct Row(Flag, [u8; 68], [u64; 2], [u8; 20]);
unsafe extern "Rust" {
    safe fn rows(i: usize, ctx: &[u64; 4]) -> Vec<Row>;
}
#[unsafe(no_mangle)]
pub fn produce(ix: Vec<usize>, ctx: [u64; 4]) -> Vec<Row> {
    ix.into_iter().flat_map(move |i| rows(i, &ctx)).collect()
}
const _: () = {
    assert!(size_of::<Row>() == 112);
    assert!(size_of::<Option<Row>>() == 112);
    assert!(size_of::<std::vec::IntoIter<Row>>() == 32);
};
