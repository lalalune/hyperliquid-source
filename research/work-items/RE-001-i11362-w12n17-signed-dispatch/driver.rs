// SPDX-License-Identifier: MIT
mod handlers;
use handlers::*;
use std::io::{self, BufRead};
fn main() {
    for len in [0,1] {
        for op in [op_slt,op_sgt] {
            let mut s = State { prefix:[0xa5;40], words:std::ptr::null_mut(), len };
            assert_eq!(unsafe { op(&mut s) },44);
            assert_eq!(s.len,len); assert!(s.words.is_null()); assert_eq!(s.prefix,[0xa5;40]);
        }
    }
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let x: Vec<u64> = line.split_whitespace().map(|x| u64::from_str_radix(x,16).unwrap()).collect();
        let mut words = [[0xabcdef0123456789;4], [x[2],x[3],x[4],x[5]], [x[6],x[7],x[8],x[9]], [0xfedcba9876543210;4]];
        let mut s = State { prefix: [0xa5;40], words: words.as_mut_ptr(), len:x[1] as usize };
        let status = unsafe { if x[0] == 0 { op_slt(&mut s) } else { op_sgt(&mut s) } };
        assert_eq!(s.prefix,[0xa5;40]); assert_eq!(s.words,words.as_mut_ptr());
        print!("{:x} {:x}",status,s.len);
        for w in words { for v in w { print!(" {:x}",v); } }
        println!();
    }
}
