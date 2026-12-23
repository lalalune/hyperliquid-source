use lib::*;
fn main() {
    let b: &mut Book = unsafe { &mut *std::hint::black_box(64usize as *mut Book) };
    std::hint::black_box(nusers(b));
    let mut j = Vec::new();
    book::far(b, std::hint::black_box(7), &Ex([0; 8]), &mut j);
    std::hint::black_box(select_pub(std::hint::black_box(unsafe { &*(8 as *const UserState) }), &b.slab, std::hint::black_box(false)));
}
