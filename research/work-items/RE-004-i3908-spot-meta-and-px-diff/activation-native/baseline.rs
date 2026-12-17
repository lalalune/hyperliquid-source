#[repr(C)]
#[derive(PartialEq, PartialOrd)]
pub struct Stamp(i32, u32, u32);
#[repr(C)]
pub struct State<const N: usize> {
    pad: [u64; 2],
    base: u64,
    pad2: [u64; 2],
    now: u64,
    pad3: [u64; 6],
    left: Stamp,
    gap: [u8; N],
    minimum: u64,
    gap2: [u8; 100],
    right: Stamp,
}
#[unsafe(no_mangle)]
pub fn first(s: &State<0x41bc>) -> u8 {
    let now = s.now;
    if s.left < s.right || now < s.minimum {
        let x = s.base;
        let (sum, ok) = x.overflowing_sub(0u64.wrapping_sub(5000));
        let limit = if ok { sum } else { x.saturating_add(5000) };
        u8::from(now >= limit)
    } else {
        2
    }
}
