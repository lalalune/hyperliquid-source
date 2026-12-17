#[repr(C, align(16))]
pub struct Builder {
    prefix: [u64; 112],
    forks: [u64; 6],
}
unsafe extern "Rust" {
    fn release(b: &mut Builder);
    fn apply(f: &mut [u64; 6], key: u8, cond: &Condition);
}
#[inline(never)]
fn dispose(b: &mut Builder) {
    unsafe { release(b) }
}
impl Drop for Builder {
    fn drop(&mut self) {
        dispose(self)
    }
}
pub enum Condition {
    Block(u64),
    Merge(Option<u64>, u64, [u64; 4]),
    Time(u64),
    Never,
}
#[inline(never)]
fn insert(f: &mut [u64; 6], key: u8, c: Condition) {
    unsafe { apply(f, key, &c) }
}

// Each predecessor is an opaque Rust ABI boundary in the relocatable probe.
// The verifier checks how these compose through the target's GOT.
macro_rules! pair {
    ($name:ident, $prev:ident, $a:literal, $ca:expr, $b:literal, $cb:expr) => {
        #[unsafe(no_mangle)]
        pub fn $name(mut b: Builder) -> Builder {
            #[inline(always)]
            fn first(mut b: Builder) -> Builder {
                unsafe extern "Rust" {
                    fn $prev(b: Builder) -> Builder;
                }
                b = unsafe { $prev(b) };
                insert(&mut b.forks, $a, $ca);
                b
            }
            b = first(b);
            insert(&mut b.forks, $b, $cb);
            b
        }
    };
}
use Condition::*;
#[unsafe(no_mangle)]
pub fn pair0(mut b: Builder) -> Builder {
    #[inline(always)]
    fn first(mut b: Builder) -> Builder {
        insert(&mut b.forks, 0, Block(0));
        b
    }
    b = first(b);
    insert(&mut b.forks, 2, Block(0));
    b
}
pair!(pair1, prev0, 1, Block(0), 3, Block(0));
pair!(pair2, prev1, 4, Block(0), 5, Block(0));
pair!(pair3, prev2, 6, Block(0), 7, Block(0));
pair!(pair4, prev3, 8, Block(0), 9, Block(0));
pair!(pair5, prev4, 10, Block(0), 11, Block(0));
pair!(pair6, prev5, 12, Block(0), 13, Block(0));
pair!(pair7, prev6, 14, Merge(None, 0, [0; 4]), 15, Time(0));
