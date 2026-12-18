// SPDX-License-Identifier: MIT
#[repr(C)]
pub struct State { prefix: [u8; 40], stack: *mut [u64;4], len: usize, gap: [u8;369], spec: u8 }
#[inline(always)]
unsafe fn shift(s: *mut State, left: bool) -> u8 {
    if (*s).spec < 5 { return 43; }
    let n=(*s).len;
    if n<2 { return 44; }
    (*s).len=n-1;
    let p=(*s).stack.add(n-2);
    let amount=*p.add(1);
    let v=*p;
    let mut out=[0;4];
    if amount[1]|amount[2]|amount[3]==0 && amount[0]<256 {
        let k=amount[0] as u32;
        let lo=v[0] as u128 | (v[1] as u128)<<64;
        let hi=v[2] as u128 | (v[3] as u128)<<64;
        let (a,b)=if left {
            if k<128 {(lo<<k,(hi<<k)|lo.checked_shr(128-k).unwrap_or(0))}
            else {(0,lo<<(k-128))}
        } else {
            if k<128 {((lo>>k)|hi.checked_shl(128-k).unwrap_or(0),hi>>k)}
            else {(hi>>(k-128),0)}
        };
        out=[a as u64,(a>>64) as u64,b as u64,(b>>64) as u64];
    }
    *p=out;
    0
}
#[no_mangle] pub unsafe extern "C" fn shift_left(s:*mut State)->u8 {shift(s,true)}
#[no_mangle] pub unsafe extern "C" fn shift_right(s:*mut State)->u8 {shift(s,false)}
