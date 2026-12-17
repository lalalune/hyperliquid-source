//! MIT. Compile-only model of the Display boundary. No linked allocator.
//! Reason names are layout placeholders. Opaque calls preserve ABI and unwind edges.
use std::alloc::{GlobalAlloc, Layout};
use std::fmt::{self, Display, Formatter};
struct Heap;
#[global_allocator]
static HEAP: Heap = Heap;
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe { allocate(l.size()) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { release(p, l.size(), 0) }
    }
}
unsafe extern "C" {
    fn release(p: *mut u8, n: usize, f: i32);
    fn allocate(n: usize) -> *mut u8;
}
pub enum Reason {
    Text(String),
    Other(String),
    Word([u64; 4]),
}
use std::hint::black_box;
#[inline(never)]
fn decode(b: &[u8]) -> Option<Reason> {
    black_box(b);
    black_box(None)
}
#[inline(never)]
fn render(r: &Reason) -> String {
    black_box(r);
    black_box(Some(String::new())).unwrap()
}
#[inline(never)]
#[unsafe(no_mangle)]
pub fn trim<'a>(s: &'a str, prefix: &str) -> &'a str {
    s.trim_start_matches(prefix)
}
pub struct Reverted(pub Option<(std::num::NonZeroUsize, &'static [u8], usize)>);
fn main() {
    black_box(&Reverted(None) as &dyn Display);
}
impl Display for Reverted {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("execution reverted")?;
        if let Some(data) = &self.0 {
            let b = data.1;
            if let Some(r) = decode(b) {
                let msg = render(&r);
                let mut s = msg.as_str();
                if matches!(r, Reason::Other(_)) {
                    s = trim(s, "revert: ");
                }
                write!(f, ": {s}")?;
            }
        }
        Ok(())
    }
}
