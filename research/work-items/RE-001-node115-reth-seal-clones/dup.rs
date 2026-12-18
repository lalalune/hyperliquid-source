#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
trait Dup {
    fn clone_box(&self) -> *mut ();
}
impl<T: Clone> Dup for T {
    fn clone_box(&self) -> *mut () {
        Box::into_raw(Box::new(self.clone())).cast()
    }
}
fn main() {
    std::hint::black_box((
        <&u8 as Dup>::clone_box as fn(&&'static u8) -> _,
        <u8 as Dup>::clone_box as fn(&u8) -> _,
    ));
}
