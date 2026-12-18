// SPDX-License-Identifier: MIT
// Independently authored from node #115 static control flow; opaque payload.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record { pub tag: u64, pub payload: [u8; 216] }
unsafe extern "C" {
    fn handler_a(second: usize, first: usize, record: *mut Record) -> u8;
    fn handler_b(second: usize, first: usize, record: *mut Record) -> u8;
    fn handler_c(second: usize, first: usize, record: *mut Record) -> u8;
}
macro_rules! adapter {
    ($name:ident, $handler:ident) => {
        /// Caller must provide a valid, aligned record; handlers own their effects.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(first: usize, second: usize, record: &Record) -> u8 {
            if record.tag == 3 { return 37; }
            // The second target comparison is ECX, deliberately not RCX.
            if record.tag as u32 == 4 { return record.payload[0]; }
            let mut copied = *record;
            unsafe { $handler(second, first, &mut copied) }
        }
    }
}
adapter!(adapter_a, handler_a);
adapter!(adapter_b, handler_b);
adapter!(adapter_c, handler_c);

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    static EXPECT: Mutex<Option<(usize, usize, Record, usize, u8)>> = Mutex::new(None);
    fn check(second: usize, first: usize, ptr: *mut Record) -> u8 {
        let (want_first,want_second,want,original,result)=EXPECT.lock().unwrap().take().expect("unexpected handler");
        assert_eq!((first,second),(want_first,want_second));
        assert_ne!(ptr as usize,original);
        unsafe { assert_eq!(*ptr,want); (*ptr).payload.fill(0); }
        result
    }
    #[unsafe(no_mangle)] extern "C" fn handler_a(s:usize,f:usize,p:*mut Record)->u8 {check(s,f,p)}
    #[unsafe(no_mangle)] extern "C" fn handler_b(s:usize,f:usize,p:*mut Record)->u8 {check(s,f,p)}
    #[unsafe(no_mangle)] extern "C" fn handler_c(s:usize,f:usize,p:*mut Record)->u8 {check(s,f,p)}
    #[test]
    fn branches_copy_and_return_boundaries() {
        assert_eq!(std::mem::size_of::<Record>(),224);
        let mut cases=0;
        for f in [adapter_a,adapter_b,adapter_c] {
            for tag in [0,1,2,3,4,5,u32::MAX as u64,0x100000003,0x100000004,u64::MAX] {
                for byte in [0,1,37,127,128,255] {
                    let mut r=Record {tag,payload:[0;216]};
                    for (i,x) in r.payload.iter_mut().enumerate(){*x=(i as u8).wrapping_mul(17).wrapping_add(byte);}
                    let saved=r;
                    let shortcut=tag==3 || tag as u32==4;
                    if !shortcut {*EXPECT.lock().unwrap()=Some((0x1234,0xabcd,r,&r as *const _ as usize,byte));}
                    let result=unsafe{f(0x1234,0xabcd,&r)};
                    assert_eq!(result,if tag==3 {37} else {byte});
                    assert_eq!(r,saved);assert!(EXPECT.lock().unwrap().is_none());cases+=1;
                }
            }
        }
        assert_eq!(cases,180);
    }
}
