#![allow(dead_code)]
#[repr(C, align(8))]
struct Input([u8; 24]);
#[repr(u16)]
enum Output {
    Empty = 187,
    Bytes([u8; 20]) = 418,
}
extern "Rust" {
    fn load() -> Input;
}
#[inline(never)]
unsafe fn convert() -> Output {
    let i = load();
    if i.0[0] == 1 {
        let q =
            i.0.as_ptr()
                .add(8)
                .cast::<*mut *const unsafe fn(*mut u8)>()
                .read();
        (**q)(q.cast());
        Output::Empty
    } else {
        Output::Bytes(i.0.as_ptr().add(1).cast::<[u8; 20]>().read())
    }
}
fn main() {
    std::hint::black_box(convert as *const ());
}
