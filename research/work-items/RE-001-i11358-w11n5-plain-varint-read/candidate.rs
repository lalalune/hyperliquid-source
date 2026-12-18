// SPDX-License-Identifier: MIT
// Independent semantic reconstruction of node #115 VA 0x619a120.
use std::io::{self, BufRead};

#[no_mangle]
#[inline(never)]
pub fn plain_varint_read(data: &[u8], offset: u32, end: u32, mmap: bool,
                         fail_read: bool, out: &mut u32, consumed: &mut u32,
                         request: &mut u32, calls: &mut u32) -> bool {
    let wanted = end.wrapping_sub(offset).min(6);
    // ReadNonMmap is a dependency seam. This adapter returns the requested
    // slice or an injected failure; it does not reconstruct disk IO/cache.
    if !mmap {
        *calls += 1;
        *request = wanted;
        if fail_read { return false; }
    }
    let bytes = &data[offset as usize..offset as usize + wanted as usize];
    let mut value = 0u32;
    for (i, &byte) in bytes.iter().take(5).enumerate() {
        value |= ((byte & 127) as u32) << (7 * i);
        if byte < 128 {
            *out = value;
            *consumed = (i + 1) as u32;
            return true;
        }
    }
    *consumed = 0;
    true
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let a: Vec<_> = line.split_whitespace().collect();
        let n = |i: usize| a[i].parse::<u32>().unwrap();
        let data: Vec<u8> = if a[6] == "-" { vec![] } else {
            a[6].as_bytes().chunks(2).map(|b|
                u8::from_str_radix(std::str::from_utf8(b).unwrap(),16).unwrap()).collect()
        };
        // Fixture precondition: an actual mapped/readable range. Invalid
        // metadata/pointers are excluded, rather than invented target errors.
        assert!(n(0) <= n(1) && n(1) as usize <= data.len());
        let (mut out, mut count, mut request, mut calls) = (n(4), n(5), 999, 0);
        let ok = plain_varint_read(&data,n(0),n(1),n(2)!=0,n(3)!=0,
                                  &mut out,&mut count,&mut request,&mut calls);
        println!("{} {} {} {} {}",ok as u8,out,count,request,calls);
    }
}
