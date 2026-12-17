// SPDX-License-Identifier: MIT
mod candidate;
use candidate::*;
use std::{cell::RefCell, panic::{catch_unwind, AssertUnwindSafe}};
#[derive(Default)]
struct Arena { blocks: Vec<Box<[u8]>>, events: Vec<String>, fail: bool, moving: bool }
thread_local! { static ARENA: RefCell<Arena> = RefCell::new(Arena::default()); }
#[no_mangle]
#[cold]
unsafe fn reserve(b: *mut Buffer, length: usize, additional: usize, align: usize, size: usize) {
    assert_eq!((additional,align,size), (1,1,1));
    let b = &mut *b;
    assert_eq!(length,b.length);
    let capacity = 8.max(b.capacity * 2).max(length + additional);
    ARENA.with(|a| {
        let mut a = a.borrow_mut();
        let old = b.capacity;
        a.events.push(format!("{}:{}:{}", old,length,capacity));
        if a.fail { panic!("synthetic allocator failure"); }
        if a.moving || old == 0 {
            let mut fresh = vec![0xcc; capacity+16].into_boxed_slice();
            fresh[..length].copy_from_slice(std::slice::from_raw_parts(b.pointer,length));
            if old != 0 { std::ptr::write_bytes(b.pointer,0xdd,old); }
            b.pointer=fresh.as_mut_ptr();
            a.blocks.push(fresh);
        }
        b.capacity=capacity;
    });
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for flag in [false,true] { for group in [false,true] {
        for length in [0,1,7,8,15,31] { for room in 0..=4 {
            for fail in [false,true] { for moving in [false,true] {
                let capacity=length+room;
                // Extra backing supports the explicit in-place allocator contract.
                let mut block=vec![0xcc; 2*capacity+32].into_boxed_slice();
                for (i,v) in block[..length].iter_mut().enumerate() { *v=(i*37+11) as u8; }
                let pointer=block.as_mut_ptr();
                ARENA.with(|a| *a.borrow_mut()=Arena { blocks:vec![block],events:vec![],fail,moving });
                let mut enc=Encoder { config:[0,0],buffer:Buffer {capacity,pointer,length} };
                let greeting=Greeting {send_abci:flag,group};
                let ok=catch_unwind(AssertUnwindSafe(|| unsafe { encode_greeting(&&greeting,&mut enc) })).map(|r| r.tag==8).unwrap_or(false);
                let b=&enc.buffer;
                let bytes=unsafe {std::slice::from_raw_parts(b.pointer,b.length)};
                let hex:String=bytes.iter().map(|v| format!("{v:02x}")).collect();
                let events=ARENA.with(|a| {
                    let a=a.borrow();
                    for block in &a.blocks {
                        if block.as_ptr()==b.pointer {
                            assert!(block[b.length..].iter().all(|v| *v==0xcc));
                        } else if capacity!=0 {
                            assert!(block[..capacity].iter().all(|v| *v==0xdd));
                            assert!(block[capacity..].iter().all(|v| *v==0xcc));
                        }
                    }
                    a.events.join(",")
                });
                println!("{} {} {length} {room} {} {}|{}|{}|{}|{hex}|{events}",flag as u8,group as u8,fail as u8,moving as u8,ok as u8,b.capacity,b.length);
            }}
        }}
    }}
}
