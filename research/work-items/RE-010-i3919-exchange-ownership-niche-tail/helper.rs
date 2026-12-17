// MIT. Independently authored raw-layout destructor projection for #115.
const NICHE: u64 = 1 << 63;
#[cfg(not(probe))]
extern "Rust" { fn prefix_drop(p: *mut u64); }
#[cfg(not(probe))]
extern "C" { fn allocation_release(p: *mut u8, size: usize, flags: u32); }

struct Cleanup { base: *mut u64, cap_word: usize, armed: bool }
impl Drop for Cleanup {
    fn drop(&mut self) {
        if self.armed { unsafe {
            let cap = *self.base.add(self.cap_word);
            if (cap as i64) > 0 {
                allocation_release(*self.base.add(self.cap_word+1) as *mut u8,
                    cap.wrapping_mul(32) as usize, 0);
            }
        }}
    }
}
/// Safety: the selected layout must provide readable words through +0xb8.
/// prefix_drop owns its prefix; the trailing allocation is owned here.
/// For real allocation release, capacity must be zero, NICHE, or fit isize/32,
/// with the matching live allocation. Re-entry/double drop is forbidden.
#[no_mangle]
pub unsafe fn drop_niche_tail(base: *mut u64) {
    let tag = *base;
    let offset = if tag == NICHE { 1 } else if (tag as i64) >= 0 || tag == NICHE+1 {
        0
    } else { return };
    let cap_word = 21+offset;
    let mut cleanup = Cleanup { base, cap_word, armed: true };
    prefix_drop(base.add(offset));
    cleanup.armed = false;
    let cap = *base.add(cap_word);
    if cap != NICHE && cap != 0 {
        allocation_release(*base.add(cap_word+1) as *mut u8,
            cap.wrapping_mul(32) as usize, 0);
    }
}

#[cfg(probe)]
mod probe {
    use super::*;
    use std::{cell::RefCell, io::{self, BufRead}, panic::{catch_unwind,AssertUnwindSafe}};
    pub struct State { pub base: usize, pub panic: bool, pub mutate: Option<u64>, pub events: Vec<String> }
    thread_local! { pub static STATE: RefCell<State> = const { RefCell::new(State {base:0,panic:false,mutate:None,events:Vec::new()}) }; }
    pub unsafe fn prefix(p: *mut u64) {
        let panic = STATE.with(|s| {
            let mut s=s.borrow_mut(); let off=p as usize-s.base;
            s.events.push(format!("D:{off}"));
            if let Some(cap)=s.mutate { *p.add(21)=cap; }
            s.panic
        });
        if panic { panic!("controlled prefix unwind") }
    }
    pub fn release(p: *mut u8, size: usize, flags: u32) {
        assert_eq!(flags,0);
        STATE.with(|s|s.borrow_mut().events.push(format!("F:{}:{size}",p as usize)));
    }
    pub fn main() {
        std::panic::set_hook(Box::new(|_|{}));
        for line in io::stdin().lock().lines() {
            let line=line.unwrap();let xs:Vec<_>=line.split_whitespace().collect();
            let tag=xs[0].parse::<u64>().unwrap();let cap=xs[1].parse::<u64>().unwrap();
            let panic=xs[2]=="1";
            let mutate=if xs[3]=="-" {None} else {Some(xs[3].parse::<u64>().unwrap())};
            let mut words=[0u64;24]; words[0]=tag;
            let off=if tag==NICHE {1} else {0};
            words[21+off]=cap;words[22+off]=0x1230;
            let original=words;
            STATE.with(|s|*s.borrow_mut()=State {base:words.as_mut_ptr() as usize,panic,mutate,events:Vec::new()});
            let result=catch_unwind(AssertUnwindSafe(||unsafe {drop_niche_tail(words.as_mut_ptr())}));
            let called=STATE.with(|s|!s.borrow().events.is_empty());
            if called { if let Some(c)=mutate {words[21+off]=original[21+off];assert_eq!(c,STATE.with(|s|s.borrow().mutate.unwrap()));} }
            assert_eq!(words,original,"descriptor changed outside opaque helper");
            STATE.with(|s| { let mut s=s.borrow_mut();s.events.push(if result.is_err(){"U"}else{"R"}.into());println!("{}",s.events.join(";")); });
        }
    }
}
#[cfg(probe)] unsafe fn prefix_drop(p: *mut u64) {probe::prefix(p)}
#[cfg(probe)] unsafe fn allocation_release(p: *mut u8,s: usize,f: u32) {probe::release(p,s,f)}
#[cfg(probe)] fn main(){probe::main()}
