// MIT. Layout probe for RE-008 global L1Map stand-ins: prints field offsets rustc 1.95.0 chooses.
use std::collections::{BTreeMap, VecDeque};
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub struct SSOV2(pub String, pub String, pub Option<String>, pub Vec<String>, pub [u64; 2]);
pub struct M1(pub L1Map<u64, [u64; 8]>, pub u64);
pub struct M2(pub M1, pub L1Map<u64, [u64; 2]>, pub [u64; 6]);
pub struct Flat(pub L1Map<u64, [u64; 8]>, pub u64, pub L1Map<u64, [u64; 2]>, pub [u64; 6]);
type RowM2 = ([u8; 20], M2);
fn main() {
    use std::mem::{offset_of, size_of};
    println!("SSOV2 fields {} {} {} {} {} size {}", offset_of!(SSOV2, 0), offset_of!(SSOV2, 1), offset_of!(SSOV2, 2), offset_of!(SSOV2, 3), offset_of!(SSOV2, 4), size_of::<SSOV2>());
    println!("row ([u8; 20], M2): key {} value {} size {}", offset_of!(RowM2, 0), offset_of!(RowM2, 1), size_of::<RowM2>());
    println!("M2 fields {} {} {} (M1.1 at {}) size {}", offset_of!(M2, 0), offset_of!(M2, 1), offset_of!(M2, 2), offset_of!(M1, 1), size_of::<M2>());
    println!("Flat fields {} {} {} {} size {}", offset_of!(Flat, 0), offset_of!(Flat, 1), offset_of!(Flat, 2), offset_of!(Flat, 3), size_of::<Flat>());
}
