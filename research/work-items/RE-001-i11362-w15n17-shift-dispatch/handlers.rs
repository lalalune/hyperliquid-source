// SPDX-License-Identifier: MIT
// Independent reconstruction from #115 static dataflow. No target code executes.
#[repr(C)]
pub struct State {
    pub prefix: [u8; 0x28],
    pub stack: *mut [u64; 4],
    pub count: usize,
    pub middle: [u8; 0x171],
    pub revision: u8,
}
#[inline(always)]
unsafe fn shift<const LEFT: bool>(s: *mut State) -> u8 {
    if (*s).revision < 5 { return 43; }
    let n = (*s).count;
    if n < 2 { return 44; }
    (*s).count = n - 1;
    let top = (*s).stack.add(n - 1);
    let amount = *top;
    let value = *top.sub(1);
    let mut result = [0u64; 4];
    if amount[1] | amount[2] | amount[3] == 0 && amount[0] < 256 {
        let n = amount[0] as u32;
        let lo = value[0] as u128 | ((value[1] as u128) << 64);
        let hi = value[2] as u128 | ((value[3] as u128) << 64);
        let (a,b) = if LEFT {
            if n < 128 { (lo << n, (hi << n) | lo.checked_shr(128-n).unwrap_or(0)) }
            else { (0, lo << (n-128)) }
        } else {
            if n < 128 { ((lo >> n) | hi.checked_shl(128-n).unwrap_or(0), hi >> n) }
            else { (hi >> (n-128), 0) }
        };
        result = [a as u64, (a >> 64) as u64, b as u64, (b >> 64) as u64];
    }
    *top.sub(1) = result;
    0
}
#[no_mangle]
pub unsafe extern "C" fn shift_left(s: *mut State) -> u8 { shift::<true>(s) }
#[no_mangle]
pub unsafe extern "C" fn shift_right(s: *mut State) -> u8 { shift::<false>(s) }
