mod node;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
fn eat_io1(e: std::io::Error) { std::hint::black_box(&e); }
#[inline(never)]
fn eat_io2(e: std::io::Error) { std::hint::black_box(&e); }
#[inline(never)]
fn eat_io3(e: std::io::Error) { std::hint::black_box(&e); }
fn main() {
    let st: &ext::State = unsafe { &*std::hint::black_box(std::ptr::null::<ext::State>()) };
    std::hint::black_box(ext::timed(&st.timer, st, ext::Key::Id(1, 2), std::hint::black_box(true)));
    std::hint::black_box(core::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));
    for f in [eat_io1 as fn(_), eat_io2, eat_io3, node::io0, node::io1, node::io2] { std::hint::black_box(f)(std::io::Error::other("x")); }
    let n: &mut node::Node = unsafe { &mut *std::hint::black_box(std::ptr::null_mut::<node::Node>()) };
    (std::hint::black_box(node::Node::drain_crash as fn(&mut node::Node)))(n);
}
