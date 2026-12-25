use std::hint::black_box;
use std::sync::Arc;

#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

fn main() {
    assert_eq!(std::mem::size_of::<mylib::Inner352>(), 352);
    assert_eq!(std::mem::size_of::<mylib::Big376>(), 376);
    black_box(mylib::keep_box376_or_arc as fn(mylib::Box376OrArc) -> Box<dyn std::any::Any>);
    black_box(mylib::touch_arc as fn(Arc<mylib::ArcPayloadC>));
    black_box(mylib::touch_inner352 as fn(mylib::Inner352));
}
