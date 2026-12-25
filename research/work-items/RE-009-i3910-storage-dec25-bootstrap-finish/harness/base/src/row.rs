// MIT.
use crate::Tree;

/// A row of the state tree, 48 bytes.
pub struct Row { pub name: &'static str, pub node: Tree }
const _: () = assert!(size_of::<Row>() == 48);

/// Other code of this module. It only keeps the module in a codegen unit of its own.
pub fn other<const N: usize>(v: &mut [u64; 8]) {
    macro_rules! step { ($($i:literal)*) => { $(v[$i % 8] = v[($i + N) % 8].wrapping_mul($i + 3) ^ v[($i * 5) % 8].rotate_left($i);)* } }
    step!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31);
}
