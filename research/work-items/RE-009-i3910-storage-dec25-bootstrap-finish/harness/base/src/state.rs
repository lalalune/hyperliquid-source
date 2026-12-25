// MIT.
use crate::{work, Home};
use std::hint::black_box;

/// Part of a state with drop code of its own.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Owned([u64; 4]);
impl Drop for Owned {
    #[inline(never)]
    fn drop(&mut self) { work(self) }
}

/// The state as it was stored, 0x27a8 bytes.
#[repr(C)]
pub struct Stored { a: Owned, b: u64, pub height: u64, p0: Owned, p1: Owned, p2: Owned, p3: Owned, p4: Owned, p5: Owned, p6: Owned, p7: Owned, p8: Owned, p9: Owned, p10: Owned, p11: Owned, p12: Owned, p13: Owned, p14: Owned, p15: Owned, p16: Owned, p17: Owned, p18: Owned, p19: Owned, p20: Owned, p21: Owned, p22: Owned, p23: Owned, rest: [u64; 1167] }
/// The state in use, 0x42c8 bytes.
#[repr(C)]
pub struct State { a: Owned, b: [u64; 367], c: [u8; 2], pub hardfork: u8, d: [u8; 5], p0: Owned, p1: Owned, p2: Owned, p3: Owned, p4: Owned, p5: Owned, p6: Owned, p7: Owned, p8: Owned, p9: Owned, p10: Owned, p11: Owned, p12: Owned, p13: Owned, p14: Owned, p15: Owned, p16: Owned, p17: Owned, p18: Owned, p19: Owned, p20: Owned, p21: Owned, p22: Owned, p23: Owned, rest: [u64; 1669] }
const _: () = assert!(size_of::<Stored>() == 0x27a8 && size_of::<State>() == 0x42c8);
const _: () = assert!(std::mem::offset_of!(Stored, height) == 0x28 && std::mem::offset_of!(State, hardfork) == 0xb9a);

pub struct Part(pub Vec<u64>, pub [u64; 3]);
impl Drop for Part {
    #[inline(never)]
    fn drop(&mut self) { work(self) }
}

#[inline(never)]
pub fn upgrade(state: Box<Stored>, selected: (String, u64), home: Home) -> Box<State> {
    work(&state);
    black_box((state, selected, home));
    black_box(None).unwrap()
}


/// Other code of this module. It only keeps the module in a codegen unit of its own.
pub fn other<const N: usize>(v: &mut [u64; 8]) {
    macro_rules! step { ($($i:literal)*) => { $(v[$i % 8] = v[($i + N) % 8].wrapping_mul($i + 3) ^ v[($i * 5) % 8].rotate_left($i);)* } }
    step!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31);
}
