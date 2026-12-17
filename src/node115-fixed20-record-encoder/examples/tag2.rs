//! Measure the tag-2 allocation and exercise first-request refusal.
#[path = "../src/tag2.rs"]
mod tag2;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::{self, BufRead};

#[derive(Clone, Copy)]
struct State {
    armed: bool,
    fail: usize,
    requests: usize,
    first_size: usize,
}
thread_local! { static STATE: Cell<State> = const { Cell::new(State { armed:false, fail:0, requests:0, first_size:0 }) }; }
struct ControlledSystem;
fn refuse(size: usize) -> bool {
    STATE
        .try_with(|state| {
            let mut s = state.get();
            if !s.armed {
                return false;
            }
            if s.requests == 0 {
                s.first_size = size;
            }
            s.requests += 1;
            let refusal = s.fail != 0 && s.requests == s.fail;
            state.set(s);
            refusal
        })
        .unwrap_or(false)
}
// Every successful request/deallocation is delegated to the real System
// allocator. Only a selected alloc/realloc during the library call returns
// null, which the library's actual Vec::try_reserve must handle safely.
unsafe impl GlobalAlloc for ControlledSystem {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if refuse(layout.size()) {
            std::ptr::null_mut()
        } else {
            unsafe { System.alloc(layout) }
        }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if refuse(layout.size()) {
            std::ptr::null_mut()
        } else {
            unsafe { System.alloc_zeroed(layout) }
        }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        if refuse(size) {
            std::ptr::null_mut()
        } else {
            unsafe { System.realloc(ptr, layout, size) }
        }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}
#[global_allocator]
static ALLOCATOR: ControlledSystem = ControlledSystem;

use node115_fixed20_record_encoder::Record;

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (fail, values) = line.split_once('\t').unwrap();
        let mut words = values.split(',');
        let record = Record {
            words: std::array::from_fn(|_| words.next().unwrap().parse().unwrap()),
            prefix: std::array::from_fn(|i| i as u8),
        };
        STATE.with(|s| {
            s.set(State {
                armed: true,
                fail: fail.parse().unwrap(),
                requests: 0,
                first_size: 0,
            })
        });
        let encoded = tag2::encode_tag2(&record);
        let state = STATE.with(|s| {
            let mut state = s.get();
            state.armed = false;
            s.set(state);
            state
        });
        print!("{}|{}|", state.requests, state.first_size);
        match encoded {
            Ok(bytes) => {
                print!("{}|", bytes.capacity());
                for byte in bytes {
                    print!("{byte:02x}");
                }
                println!();
            }
            Err(_) => println!("refused"),
        }
    }
}
