#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::collections::{BTreeMap, btree_map::IntoIter};
#[repr(C)]
pub struct Tx([u64; 42]);
unsafe extern "Rust" {
    safe fn release_tx(tx: &mut Tx);
}
impl Drop for Tx {
    #[inline(never)]
    fn drop(&mut self) {
        release_tx(self)
    }
}
type Address = [u8; 20];
type Row = ([u64; 2], Tx);
type Map = BTreeMap<Address, Vec<Row>>;
type It = IntoIter<Address, Vec<Row>>;
#[unsafe(no_mangle)]
pub static DROP: unsafe fn(*mut Map) = std::ptr::drop_in_place::<Map>;
#[unsafe(no_mangle)]
pub fn step(it: &mut It) -> Option<(Address, Vec<Row>)> {
    it.next()
}
fn main() {
    std::hint::black_box((DROP, step, std::ptr::drop_in_place::<It> as *const ()));
}
