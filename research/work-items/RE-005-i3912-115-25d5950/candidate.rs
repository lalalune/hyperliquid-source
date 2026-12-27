#![crate_type = "lib"]
extern crate dec;
use dec::{parse_decimal, Error};
extern "C" {
    fn sdallocx(p: *mut u8, n: usize, f: i32);
    fn mallocx(n: usize, f: i32) -> *mut u8;
}
struct Alloc;
unsafe impl std::alloc::GlobalAlloc for Alloc {
    unsafe fn alloc(&self, l: std::alloc::Layout) -> *mut u8 {
        mallocx(l.size(), l.align().trailing_zeros() as i32)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: std::alloc::Layout) {
        sdallocx(p, l.size(), l.align().trailing_zeros() as i32)
    }
}
#[global_allocator]
static ALLOC: Alloc = Alloc;
#[no_mangle]
pub fn check(s: String) -> Result<String, Error> {
    validate(&s)?;
    Ok(s)
}
pub fn validate(s: &String) -> Result<(), Error> {
    if s.len() > 100 {
        return Err(Error::TooLong);
    }
    if number(s).is_ok_and(|v| v < 0.0) {
        return Err(Error::Negative);
    }
    Ok(())
}
fn number(s: &str) -> Result<f64, Error> {
    parse_decimal(s)?.to_f64().ok_or(Error::NotANumber)
}
