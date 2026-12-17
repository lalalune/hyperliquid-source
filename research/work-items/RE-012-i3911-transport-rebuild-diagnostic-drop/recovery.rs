// MIT. Independent recovery from #115 instructions, not inferred source.
#[repr(C, align(8))]
pub struct Diagnostic { table: u64, backtrace: [u8;48], message: [u64;2] }
unsafe extern "C" { fn release_object(p: *mut u8, size: usize, mode: usize); }
unsafe extern "C-unwind" { fn drop_backtrace(p: *mut u8); }
struct Release(*mut Diagnostic);
impl Drop for Release {
    fn drop(&mut self) { unsafe { release_object(self.0.cast(),72,0) } }
}
/// Valid, uniquely owned 72-byte object; helpers must implement the target ABI.
#[unsafe(no_mangle)]
pub unsafe extern "C-unwind" fn diagnostic_drop(p: *mut Diagnostic) {
    let _release = Release(p);
    if unsafe { p.cast::<u8>().add(8).cast::<u32>().read() } == 2 {
        unsafe { drop_backtrace(p.cast::<u8>().add(16)) };
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    thread_local! { static EVENTS: RefCell<Vec<(u8,usize,usize,usize)>> = const {RefCell::new(Vec::new())}; static FAIL: RefCell<bool> = const {RefCell::new(false)}; }
    #[unsafe(no_mangle)]
    unsafe extern "C" fn release_object(p:*mut u8,n:usize,m:usize) { EVENTS.with(|e|e.borrow_mut().push((0,p as usize,n,m))); }
    #[unsafe(no_mangle)]
    unsafe extern "C-unwind" fn drop_backtrace(p:*mut u8) {
        EVENTS.with(|e|e.borrow_mut().push((1,p as usize,0,0)));
        if FAIL.with(|f|*f.borrow()) { panic!("controlled helper unwind") }
    }
    #[test]
    fn boundaries_and_unwind() {
        assert_eq!(std::mem::size_of::<Diagnostic>(),72);
        assert_eq!(std::mem::align_of::<Diagnostic>(),8);
        for tag in [0u64,1,2,3,255,0xffff_ffff,0x1_0000_0002,0x2_0000_0000,u64::MAX] {
            for fail in [false,true] {
                let mut d=Diagnostic{table:0x649e448,backtrace:[0xa5;48],message:[0x11223344,usize::MAX as u64]};
                d.backtrace[..8].copy_from_slice(&tag.to_le_bytes());
                let p=&mut d as *mut Diagnostic;
                EVENTS.with(|e|e.borrow_mut().clear()); FAIL.with(|f|*f.borrow_mut()=fail);
                let result=std::panic::catch_unwind(|| unsafe{diagnostic_drop(p)});
                let active=tag as u32==2;
                assert_eq!(result.is_err(),active && fail);
                let mut expected=Vec::new();
                if active { expected.push((1,p as usize+16,0,0)); }
                expected.push((0,p as usize,72,0));
                EVENTS.with(|e|assert_eq!(*e.borrow(),expected));
                assert_eq!(d.message,[0x11223344,u64::MAX]);
                assert_eq!(d.table,0x649e448);
            }
        }
    }
}
