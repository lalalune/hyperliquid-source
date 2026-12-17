// Independently authored from node #115 static ABI observations. MIT.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Stamp { pub seconds: i64, pub nanos: u32 }
#[repr(C)]
pub struct Difference { pub tag: u64, pub seconds: u64, pub nanos: u32 }
extern "Rust" {
    fn clock_sample(id: i32) -> Stamp;
    fn difference(out: *mut Difference, now: *const Stamp, start: *const Stamp);
}
#[no_mangle]
pub unsafe fn elapsed(start_seconds: i64, start_nanos: u32) -> f64 {
    let now = clock_sample(1);
    let start = Stamp { seconds: start_seconds, nanos: start_nanos };
    let mut result = core::mem::MaybeUninit::<Difference>::uninit();
    difference(result.as_mut_ptr(), &now, &start);
    let result = result.assume_init();
    let value = if result.tag as u8 == 0 {
        result.seconds as f64 + (result.nanos as i32) as f64 / 1_000_000_000.0
    } else { 0.0 };
    match value.partial_cmp(&f64::INFINITY) { Some(core::cmp::Ordering::Less | core::cmp::Ordering::Greater) => value, _ => 0.0 }
}
