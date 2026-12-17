// MIT. Inert callback tests of newly authored code only; no target execution.
#[path="drop.rs"] mod recovered;
use std::cell::RefCell;
thread_local! { static EVENTS: RefCell<Vec<(u8, usize, usize, i32)>> = const { RefCell::new(Vec::new()) }; }
#[no_mangle]
fn nested_boundary(p: *mut u8) { EVENTS.with(|e| e.borrow_mut().push((1,p as usize,0,0))); }
#[no_mangle]
extern "C" fn _rjem_sdallocx(p: *mut u8, n: usize, flags: i32) {
    EVENTS.with(|e| e.borrow_mut().push((2,p as usize,n,flags)));
}
fn main() {
    let mut count=0;
    for tag in 0..8 {
        for cap in [0,1,2,255,4096,(isize::MAX as usize)/32] {
            for len in [0,cap] {
                let mut words=[0x5555555555555555u64;8];
                words[0]=(words[0]&!255)|tag;
                words[2]=cap as u64; words[3]=0x12340000; words[4]=len as u64;
                let saved=words;
                let p=words.as_mut_ptr().cast::<u8>();
                EVENTS.with(|e|e.borrow_mut().clear());
                unsafe { recovered::request_drop(p); }
                let expected=match tag {
                    4=>vec![(1,p as usize+8,0,0)],
                    6=>vec![(1,p as usize+16,0,0)],
                    7 if cap!=0=>vec![(2,0x12340000,cap*32,0)],
                    _=>vec![],
                };
                EVENTS.with(|e|assert_eq!(*e.borrow(),expected,"tag={tag} cap={cap} len={len}"));
                assert_eq!(words,saved);
                count+=1;
            }
        }
    }
    println!("{count} callback boundary cases passed; storage unchanged; no real allocations freed");
}
