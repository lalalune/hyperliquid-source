// MIT. Independently authored from #115 instruction observations.
#[repr(C)]
pub struct Block { pub next: *mut Block }
#[repr(C)]
pub struct Queue {
    pub head: u64,
    pub block: *mut Block,
    pub opaque: [u64; 14],
    pub tail: u64,
}
pub type Release = unsafe extern "C" fn(*mut Block, usize, u32);

/// Caller supplies a valid queue, enough linked blocks for the modular index
/// interval, exclusive ownership, and a non-unwinding release operation.
/// Only block links are read; queue metadata is not modified.
#[no_mangle]
pub unsafe extern "C" fn fee_queue_drain(q: &Queue, release: Release) {
    let mut index = q.head & !1;
    let end = q.tail & !1;
    let mut block = q.block;
    while index != end {
        if index & 0x7e == 0x7e {
            let next = (*block).next;
            release(block, 0x5f0, 0);
            block = next;
        }
        index = index.wrapping_add(2);
    }
    release(block, 0x5f0, 0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    thread_local! { static LOG: RefCell<Vec<(usize, usize, u32)>> = const {RefCell::new(Vec::new())}; }
    unsafe extern "C" fn release(p: *mut Block, n: usize, a: u32) {
        LOG.with(|l|l.borrow_mut().push((p as usize,n,a)));
        // Invalidate the link: continuation must use the value read before release.
        (*p).next = std::ptr::null_mut();
    }
    fn run(head:u64, tail:u64, count:usize) {
        let mut blocks: Vec<Box<Block>> = (0..count).map(|_|Box::new(Block{next:std::ptr::null_mut()})).collect();
        let ptrs:Vec<*mut Block> = blocks.iter_mut().map(|b| &mut **b as *mut Block).collect();
        for i in 0..count-1 {blocks[i].next=ptrs[i+1];}
        let q=Queue{head,block:ptrs[0],opaque:[0xdeadbeef;14],tail};
        LOG.with(|l|l.borrow_mut().clear());
        unsafe {fee_queue_drain(&q,release)};
        LOG.with(|l|assert_eq!(*l.borrow(),ptrs.iter().map(|p|(*p as usize,0x5f0,0)).collect::<Vec<_>>()));
        assert_eq!((q.head,q.tail,q.block,q.opaque),(head,tail,ptrs[0],[0xdeadbeef;14]));
    }
    #[test] fn empty_and_tag_bits() { for (h,t) in [(0,0),(0,1),(1,0),(1,1),(126,127)] {run(h,t,1);} }
    #[test] fn boundary_is_processed_before_increment() {run(124,126,1);run(126,128,2);run(127,129,2);run(128,130,1);}
    #[test] fn multiple_blocks_and_wrapping() {run(0,256,3);run(u64::MAX-1,0,2);run(u64::MAX-3,2,2);}
    #[test] fn all_low_byte_starts_and_short_spans() {
        // Independent boundary oracle: multiples of 128 crossed in the unwrapped interval.
        for start in 0u64..256 {for steps in 0u64..130 {
            let h=start & !1;let t=h+steps*2;
            let count=(t/128-h/128) as usize+1;
            run(start,t|(start&1),count);
        }}
    }
    #[test] fn layout() {assert_eq!(std::mem::offset_of!(Queue,tail),0x80);assert_eq!(std::mem::offset_of!(Queue,block),8);}
}
