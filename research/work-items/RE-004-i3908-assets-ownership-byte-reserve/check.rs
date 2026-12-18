// MIT. Runs only the independently authored reconstruction and local mocks.
#[path="reserve.rs"] mod recovered;
use recovered::{Buffer, Outcome, Error};
use std::{cell::RefCell, num::NonZeroUsize, panic::{catch_unwind, AssertUnwindSafe}};
thread_local! { static STATE: RefCell<(Vec<[usize;5]>, bool, Option<[usize;2]>)> = const { RefCell::new((Vec::new(), false, None)) }; }
#[no_mangle]
pub unsafe fn grow(out: *mut Outcome, old: usize, pointer: usize, new: usize, align: usize, size: usize) {
    STATE.with(|s| {
        let mut s=s.borrow_mut(); s.0.push([old,pointer,new,align,size]);
        out.write(if s.1 {Err(Error::AllocError {align:NonZeroUsize::new(1).unwrap(),size:new})} else {Ok((0x12340000,new))});
    });
}
#[no_mangle]
pub fn fail(error: Error) -> ! {
    let e=match error {Error::CapacityOverflow=>[0,0],Error::AllocError{align,size}=>[align.get(),size]};
    STATE.with(|s| s.borrow_mut().2=Some(e)); panic!("mock reserve error");
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for line in std::fs::read_to_string(std::env::args().nth(1).unwrap()).unwrap().lines() {
        let n:Vec<usize>=line.split(',').map(|v|v.parse().unwrap()).collect();
        let (cap,len,add,expected,overflow)=(n[0],n[1],n[2],n[3],n[4]!=0);
        for failed in [false,true] {
            STATE.with(|s|*s.borrow_mut()=(Vec::new(),failed,None));
            let mut b=Buffer{capacity:cap,pointer:0x56780000};
            let result=catch_unwind(AssertUnwindSafe(||unsafe{recovered::reserve_bytes(&mut b,len,add)}));
            STATE.with(|s| {
                let s=s.borrow();
                if overflow {
                    assert!(result.is_err()); assert!(s.0.is_empty()); assert_eq!(s.2,Some([0,0]));
                } else {
                    assert_eq!(s.0,vec![[cap,0x56780000,expected,1,1]]);
                    if failed {assert!(result.is_err());assert_eq!(s.2,Some([1,expected]));}
                    else {assert!(result.is_ok());assert_eq!(s.2,None);assert_eq!(b.pointer,0x12340000);assert_eq!(b.capacity,expected);}
                }
                if overflow||failed {assert_eq!(b.capacity,cap);assert_eq!(b.pointer,0x56780000);}
            });
        }
    }
    println!("Rust boundary fixtures and failure ownership controls passed");
}
