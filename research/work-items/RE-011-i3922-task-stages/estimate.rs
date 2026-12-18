struct Request<const N: usize>(Option<u128>, [u128; 28]);
struct Account<const N: usize>([u64; 24]);
impl<const N: usize> Drop for Account<N> {
    fn drop(&mut self) {
        opaque!();
        black_box((self, N));
        if black_box(false) {
            panic!()
        }
    }
}
impl<const N: usize> Drop for Request<N> {
    fn drop(&mut self) {
        opaque!();
        black_box((self, N));
        if black_box(false) {
            panic!()
        }
    }
}
type Overrides = std::collections::HashMap<
    [u8; 20],
    Account<2>,
    std::hash::BuildHasherDefault<std::collections::hash_map::DefaultHasher>,
>;
type EstimateInputs = (Request<1>, Option<Overrides>);
pub struct Estimate {
    worker: Arc<Worker>,
    inputs: EstimateInputs,
    context: [u64; 4],
    permit: Permit,
}
#[inline(never)]
pub fn retain() {
    black_box(std::ptr::drop_in_place::<Account<2>> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Request<1>> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<EstimateInputs> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Overrides> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Estimate> as unsafe fn(_));
}
