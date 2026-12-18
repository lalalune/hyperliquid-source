// Only the calling conventions of the selector and formatter are modeled.
#[repr(C)]
pub struct Spec {
    pub other: [u64; 113],
    pub id: u64,
}
#[inline(never)]
pub fn network(kind: u8) -> &'static &'static Spec {
    if black_box(kind) == 0 {
        panic!()
    }
    black_box(&&Spec {
        other: [0; 113],
        id: 0,
    })
}
#[inline(never)]
pub fn decimal(n: u64, buf: &mut [std::mem::MaybeUninit<u8>]) -> &str {
    black_box((n, buf));
    black_box("")
}
