//! MIT. Node #115 side-name validation helpers. Object comparison only.

// Layout probe. The full tag set and destructor are deliberately opaque.
#[repr(u16)]
pub enum Error {
    Other = 0,
    TooLong(*const String) = 344,
    Wide([u128; 6]) = 417,
}
unsafe extern "Rust" {
    fn release(error: &mut Error);
}
impl Drop for Error {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release(self) }
    }
}

type Name<'a> = Result<&'a String, Error>;
const _: () = assert!(size_of::<Name>() == 112 && align_of::<Name>() == 16);

#[unsafe(no_mangle)]
pub fn combine(input: [Name<'_>; 2]) -> Result<[&String; 2], Error> {
    let [a, b] = input;
    match (a, b) {
        (Ok(a), Ok(b)) => Ok([a, b]),
        (Err(first), Err(_)) => Err(first),
        (Err(first), Ok(_)) => Err(first),
        (Ok(_), Err(second)) => Err(second),
    }
}

/// # Safety
/// Both pointers must be valid for shared access to n consecutive
/// String references for the duration of the comparison.
#[unsafe(no_mangle)]
pub unsafe fn same_names(a: *const &String, b: *const &String, n: usize) -> bool {
    let left = unsafe { std::slice::from_raw_parts(a, n) };
    let right = unsafe { std::slice::from_raw_parts(b, n) };
    left == right
}

/// Negative control. Comparing lengths alone misses unequal text.
///
/// # Safety
/// The same conditions as same_names apply.
#[unsafe(no_mangle)]
pub unsafe fn same_sizes(a: *const &String, b: *const &String, n: usize) -> bool {
    let left = unsafe { std::slice::from_raw_parts(a, n) };
    let right = unsafe { std::slice::from_raw_parts(b, n) };
    left.iter().zip(right).all(|(x, y)| x.len() == y.len())
}
