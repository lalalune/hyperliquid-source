// Static library roots only. Never executed.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[no_mangle]
pub fn archive_roots() -> [*const (); 9] {
    [
        put_block as *const (),
        row::put_place as *const (),
        row::put_height as *const (),
        more_block as *const (),
        keep_drop as *const (),
        row::keep_write as *const (),
        row::keep_concat as *const (),
        row::io_a as *const (),
        row::io_b as *const (),
    ]
}
mod row;
use row::{keep_drop, more_block, put_block};

mod projection;
impl evm::BlockAndReceipts {
    #[inline]
    pub fn height(&self) -> u64 {
        self.block.0.height
    }
}
