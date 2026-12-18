#[repr(C)]
pub struct Payload(Block, Vec<Arc<Vec<u8>>>);
const _: () = assert!(std::mem::size_of::<Payload>() == 400);

fn main() {
    use std::ptr::drop_in_place as drop_fn;
    std::hint::black_box(drop_fn::<Payload> as *const ());
    std::hint::black_box(drop_fn::<Vec<Arc<Vec<u8>>>> as *const ());
    std::hint::black_box(drop_fn::<Parent> as *const ());
    std::hint::black_box(arc::release as *const ());
}
