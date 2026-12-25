//! Offline probe for the node 115 method router constructor. MIT.
/// Unrelated work that gives a module its size. It only steers how rustc groups modules into units.
macro_rules! ballast {
    ($($a:literal)*) => {
        fn step<const A: usize, const B: usize>(v: &mut [u64; 8]) {
            for at in 0..8 {
                v[at] = std::hint::black_box(v[(at * A + B) % 8].wrapping_mul(A as u64 + 3) ^ v[(at + B) % 8]);
            }
            v[A % 8] = std::hint::black_box(v[B % 8].rotate_left(A as u32) ^ v[(A + B) % 8]);
            v[B % 8] = std::hint::black_box(v[A % 8].rotate_left(B as u32) ^ v[(A * B) % 8]);
        }
        fn row<const A: usize>(v: &mut [u64; 8]) {
            $( step::<A, $a>(v); )*
        }
        pub fn ballast(v: &mut [u64; 8]) {
            $( row::<$a>(v); )*
        }
    };
}
/// Map code with other key types, for the size of the hashbrown units.
macro_rules! maps {
    ($($n:literal)*) => {
        pub fn maps() {
            $({
                let mut map = std::collections::HashMap::<[u8; $n], u64>::new();
                map.insert(std::hint::black_box([0; $n]), 1);
                for pair in map.drain() {
                    std::hint::black_box(pair);
                }
            })*
        }
    };
}
maps!(1 2 3 4 5 6 7 8);
pub mod evm_rpc;
pub mod identity;
pub mod method_router;
#[cfg(test)]
mod tests;
