// MIT. Independently authored from the #115 instruction/ABI observations.
#![allow(dead_code)]
#[repr(C)]
pub struct Vtable {
    pub drop: Option<unsafe fn(*mut u8)>,
    pub size: usize,
    pub align: core::num::NonZeroUsize,
}
#[cfg(not(test))]
unsafe extern "C" { fn release(data: *mut u8, size: usize, align_log: u32); }
struct Allocation { data: *mut u8, table: *const Vtable }
impl Drop for Allocation {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let size = (*self.table).size;
            if size != 0 {
                let align = (*self.table).align.get();
                let log = if align <= 16 && align <= size { 0 } else { align.trailing_zeros() };
                release(self.data, size, log);
            }
        }
    }
}
#[unsafe(no_mangle)]
pub unsafe fn release_owner(data: *mut u8, table: *const Vtable) {
    if data.is_null() { return; }
    let allocation = Allocation { data, table };
    if let Some(drop) = (*table).drop { drop(data); }
    drop(allocation);
}

#[cfg(test)]
std::thread_local! { static EVENTS: std::cell::RefCell<Vec<(usize,usize,u32)>> = const { std::cell::RefCell::new(Vec::new()) }; }
#[cfg(test)]
unsafe fn release(p: *mut u8, n: usize, a: u32) { EVENTS.with(|e| e.borrow_mut().push((p as usize,n,a))); }
#[cfg(test)]
mod tests {
    use super::*;
    unsafe fn destructor(p: *mut u8) { EVENTS.with(|e| e.borrow_mut().push((p as usize,usize::MAX,0))); }
    unsafe fn panicking(p: *mut u8) { destructor(p); panic!("synthetic destructor failure"); }
    fn run(present: bool, size: usize, align: usize, d: Option<unsafe fn(*mut u8)>) -> Vec<(usize,usize,u32)> {
        EVENTS.with(|e| e.borrow_mut().clear());
        let t=Vtable{drop:d,size,align:core::num::NonZeroUsize::new(align).unwrap()};
        let p=if present { 0x1000usize as *mut u8 } else { std::ptr::null_mut() };
        let _=std::panic::catch_unwind(|| unsafe { release_owner(p,&t) });
        EVENTS.with(|e| e.borrow().clone())
    }
    #[test] fn absent_does_not_read_vtable() { unsafe { release_owner(std::ptr::null_mut(),std::ptr::null()); } }
    #[test] fn zero_sized_still_drops_but_never_releases() {
        assert!(run(true,0,1,None).is_empty());
        assert_eq!(run(true,0,1,Some(destructor)),vec![(0x1000,usize::MAX,0)]);
        assert_eq!(run(true,0,32,Some(panicking)),vec![(0x1000,usize::MAX,0)]);
    }
    #[test] fn allocation_boundaries_and_unwind_order() {
        let mut count=0;
        for a in [1usize,2,4,8,16,32,64,1<<31,1usize<<63] {
            for n in [1,a.saturating_sub(1).max(1),a,a.saturating_add(1),usize::MAX] {
                // Independent expected allocator-class rule: small alignments fitting size use class 0.
                let expected=match a {1|2|4|8|16 if n>=a=>0,_=>a.ilog2()};
                for d in [None,Some(destructor as unsafe fn(*mut u8)),Some(panicking as unsafe fn(*mut u8))] {
                    let mut want=Vec::new();
                    if d.is_some() {want.push((0x1000,usize::MAX,0));}
                    want.push((0x1000,n,expected));
                    assert_eq!(run(true,n,a,d),want);
                    count+=1;
                }
            }
        }
        assert_eq!(count,135);
    }
}
