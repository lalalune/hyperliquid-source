// SPDX-License-Identifier: MIT
mod grow;
use grow::{Journal, Outcome};
use std::io::{self, BufRead};
static mut FRAME: [usize;5] = [0;5];
static mut INPUT: [usize;6] = [0;6];
unsafe fn unchanged() {
    unsafe {
        let f=core::ptr::addr_of!(FRAME).read(); let x=core::ptr::addr_of!(INPUT).read();
        assert_eq!(f,[0x12345678,x[0],x[1],x[2],0xfedcba98]);
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn finish_grow(out: *mut Outcome, old: usize, ptr: usize,
                                new: usize, align: usize, stride: usize) {
    unsafe {
        unchanged();
        let x=core::ptr::addr_of!(INPUT).read();
        assert_eq!((old,ptr,new,align,stride),(x[0],x[1],x[0].wrapping_mul(2).max(4),8,88));
        out.write(Outcome{tag:x[3] as u32,padding:0xa5a5a5a5,first:x[4],second:x[5]});
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn grow_error(a: usize,b: usize)->! {
    unsafe {
        unchanged(); let x=core::ptr::addr_of!(INPUT).read();
        assert_eq!((a,b),(x[4],x[5]));
        println!("error {:x} {:x} {:x} {a:x} {b:x}",x[0],x[1],x[2]);
    }
    std::process::exit(0)
}
fn main() {
    for line in io::stdin().lock().lines() {
        let v:Vec<usize>=line.unwrap().split_whitespace().map(|w|usize::from_str_radix(w,16).unwrap()).collect();
        let x:[usize;6]=v.try_into().unwrap();
        unsafe {
            INPUT=x; FRAME=[0x12345678,x[0],x[1],x[2],0xfedcba98];
            let p=core::ptr::addr_of_mut!(FRAME).cast::<usize>().add(1).cast::<Journal>();
            grow::journal_grow(p);
            let f=core::ptr::addr_of!(FRAME).read();
            assert_eq!(f[0],0x12345678);assert_eq!(f[4],0xfedcba98);assert_eq!(f[3],x[2]);
            println!("ok {:x} {:x} {:x}",f[1],f[2],f[3]);
        }
    }
}
