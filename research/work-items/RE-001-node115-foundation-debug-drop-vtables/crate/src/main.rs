//! `dyn Debug` vtables with drop glue, as `Result::unwrap` passes the error to `unwrap_failed`.
//! Each stand-in has a `Drop` impl and the size and alignment of the node error type it is
//! compared with; the drop and fmt identities rest on the registered slot windows.
use core::fmt;
use std::hint::black_box;

macro_rules! standin {
    ($name:ident, $n:expr) => {
        pub struct $name(pub [u64; $n]);
        impl Drop for $name {
            fn drop(&mut self) {
                black_box(&mut self.0);
            }
        }
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.debug_tuple(stringify!($name)).field(&self.0[0]).finish()
            }
        }
    };
}

standin!(D8, 1);
standin!(D16, 2);
standin!(D24, 3);
standin!(D40, 5);

fn pick<E>(n: u64, e: impl FnOnce(u64) -> E) -> Result<u64, E> {
    if n == 0 { Ok(n) } else { Err(e(n)) }
}

fn main() {
    let mut t = pick(black_box(0), |v| D8([v; 1])).unwrap();
    t += pick(black_box(0), |v| D16([v; 2])).unwrap();
    t += pick(black_box(0), |v| D24([v; 3])).unwrap();
    t += pick(black_box(0), |v| D40([v; 5])).unwrap();
    println!("{}", t);
}
