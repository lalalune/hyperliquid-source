#[repr(C)]
struct Record(u8, [u8; 7], usize, u8, [u8; 15]);
#[repr(C)]
struct Input(usize, u32);
extern "Rust" {
    fn read_raw(p: usize) -> Record;
}
#[inline(never)]
fn read(p: usize) -> Record {
    unsafe { read_raw(p) }
}
#[inline(never)]
unsafe fn build(out: *mut Record, input: &mut Input) {
    if input.1 == 0 {
        (*out).3 = 3;
        (*out).0 = 9;
        return;
    }
    input.1 -= 1;
    let r = read(input.0);
    let tag = r.0;
    if tag == 9 {
        #[repr(C, packed)]
        struct Payload(usize, u8);
        out.cast::<u8>()
            .add(8)
            .cast::<Payload>()
            .write(Payload(r.2, r.3));
        (*out).0 = 9;
    } else {
        std::hint::cold_path();
        (*out).1 = r.1;
        let b = r.2;
        let c = r.3;
        std::ptr::copy_nonoverlapping(r.4.as_ptr(), std::ptr::addr_of_mut!((*out).4).cast(), 15);
        std::ptr::copy_nonoverlapping(&tag, std::ptr::addr_of_mut!((*out).0), 1);
        (*out).2 = b;
        (*out).3 = c;
    }
}
fn main() {
    std::hint::black_box(build as *const ());
}
