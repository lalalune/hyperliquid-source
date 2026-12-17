//! Outcome rows as modelled in RE-001-node115-foundation-zip, with their drop glue.
include!("alloc.rs");
use std::ptr::drop_in_place as glue;

pub enum Detail { A([u8; 40]), B, C, D, E(String) }
pub enum Row {
    A(Vec<Detail>), B(Vec<Option<String>>), C([u8; 56]), D(Vec<u64>), E(Option<String>), F(Option<String>),
    G, H, I, J, K, L, M(Vec<String>), N, O,
}
pub type Outcome = Result<Row, String>;

unsafe extern "Rust" {
    fn opaque(p: *mut u64);
}

/// Opaque 240-byte head of an executed row. Its drop may unwind.
#[repr(C)]
pub struct Head([u64; 30]);
impl Drop for Head {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { opaque(self.0.as_mut_ptr()) }
    }
}

/// Outcome whose drop glue is not known to the caller as non-unwinding.
#[repr(C)]
pub struct FarOutcome([u64; 8]);
impl Drop for FarOutcome {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { opaque(self.0.as_mut_ptr().add(1)) }
    }
}

#[repr(C)]
pub struct Bundle {
    head: [u8; 32],
    items: Vec<Outcome>,
}

/// 360-byte row: a 240-byte value, one outcome and 56 plain bytes.
#[repr(C)]
pub struct Executed<T> {
    head: Head,
    outcome: T,
    tail: [u64; 7],
}

const _: () = {
    assert!(size_of::<Outcome>() == 0x40 && size_of::<Bundle>() == 0x38);
    assert!(size_of::<(u64, Bundle)>() == 0x40 && size_of::<Executed<Outcome>>() == 0x168);
};

#[inline(never)]
pub fn release_all(v: Vec<Bundle>) {
    drop(v)
}

fn main() {
    use std::hint::black_box as b;
    b(glue::<Bundle> as unsafe fn(_));
    b(glue::<(u64, Bundle)> as unsafe fn(_));
    b(glue::<Vec<Bundle>> as unsafe fn(_));
    b(glue::<Vec<(u64, Bundle)>> as unsafe fn(_));
    b(glue::<Vec<Executed<Outcome>>> as unsafe fn(_));
    b(glue::<Vec<Executed<FarOutcome>>> as unsafe fn(_));
    b(release_all as fn(_));
}
