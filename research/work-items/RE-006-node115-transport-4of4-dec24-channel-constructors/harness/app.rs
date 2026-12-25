//! One constructor and one drop user for each of the eleven payload sizes, and ten unrelated functions that set the unit layout.
use std::hint::black_box; use std::sync::Arc; use net::*;
#[global_allocator] static H: heap::J = heap::J;
type One = Arc<Vec<u8>>; type Two = (One, One);
pub struct Timed<T>(std::num::NonZeroU32, u32, u32, T);
#[inline(never)] fn release<T>(a: Tx<T>, b: Rx<T>, v: &mut Vec<Rx<T>>, w: &mut Vec<Tx<T>>) { v.clear(); w.clear(); drop(b); drop(a) }
macro_rules! c { ($f:ident, $a:tt, $($t:ty),*) => {$( black_box($f::<$t> as fn $a -> _); black_box(release::<$t> as fn(_, _, _, _)); )*} }
fn main() { pad::keep(); #[cfg(boxed)] black_box(hook::<u64> as fn() -> _); c!(pair, (_, _), One, Timed<One>, Timed<Two>, Two); c!(fixed, (_), String, u64, [u64; 22], [u64; 8], [u64; 5], [u64; 47], (u64, [u64; 4])); }
mod pad { #[inline(never)] pub fn f<const N: usize>(n: usize, a: &[[u32; N]], y: [u32; N]) -> (Vec<[u32; N]>, Vec<[u32; N]>) { let mut v = vec![y; n]; v.extend_from_slice(a); v.insert(n / 2, a[0]); v.swap_remove(n / 3); v.resize(n * 2, y); let w = v.split_off(n); v.truncate(n); (v, w) }
#[inline(never)] pub fn keep() { std::hint::black_box([f::<1> as *const (), f::<2> as *const (), f::<3> as *const (), f::<4> as *const (), f::<5> as *const (), f::<6> as *const (), f::<7> as *const (), f::<8> as *const (), f::<9> as *const (), f::<10> as *const ()]); } }
