// SPDX-License-Identifier: MIT
mod handlers;
use handlers::*;
use std::io::{self, BufRead};
fn main() {
    assert_eq!(std::mem::offset_of!(State, revision), 0x1a9);
    assert_eq!(std::mem::offset_of!(State, count), 0x30);
    assert_eq!(std::mem::offset_of!(State, stack), 0x28);
    for line in io::stdin().lock().lines() {
        let line=line.unwrap();
        let x:Vec<u64>=line.split_whitespace().map(|s|u64::from_str_radix(s,16).unwrap()).collect();
        let mut words=[[0xabcdef0123456789;4];4];
        let count=x[2] as usize;
        let idx=count.saturating_sub(1);
        words[idx].copy_from_slice(&x[4..8]);
        if count>=2 {words[idx-1].copy_from_slice(&x[8..12]);}
        let pointer=if x[3]!=0 {std::ptr::null_mut()} else {words.as_mut_ptr()};
        let mut state=State {prefix:[0xa7;0x28],stack:pointer,count,middle:[0x69;0x171],revision:x[1] as u8};
        let result=unsafe {if x[0]==0 {shift_left(&mut state)} else {shift_right(&mut state)}};
        assert_eq!(state.prefix,[0xa7;0x28]);assert_eq!(state.middle,[0x69;0x171]);
        assert_eq!(state.revision,x[1] as u8);assert_eq!(state.stack,pointer);
        print!("{:x} {:x}",result,state.count);
        for word in words { for limb in word {print!(" {:x}",limb);} }
        println!();
    }
}
