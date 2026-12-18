const ID_WORD: usize = if cfg!(adjacent_field) { 112 } else { 113 };
// Layout witnesses only. The shared lazy lookup itself is outside the comparison.
#[repr(C)]
pub struct Server {
    pub opaque: [u64; 125],
    pub network: u32,
}
impl Drop for Server {
    fn drop(&mut self) {
        if black_box(false) {
            panic!()
        }
    }
}
#[repr(C)]
pub struct Spec {
    pub other: [u64; ID_WORD],
    pub id: u64,
}
#[inline(never)]
pub fn network(kind: u32) -> &'static &'static Spec {
    if black_box(kind) == 0 {
        panic!()
    }
    black_box(&&Spec {
        other: [0; ID_WORD],
        id: 0,
    })
}
