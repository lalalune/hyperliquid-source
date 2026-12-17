// SPDX-License-Identifier: MIT
mod entry;
use entry::{Table,storage_entry};
use std::io::{self,Read};
#[unsafe(no_mangle)]
static mut GLOBAL_SEED: u64 = 0;
static mut CALLS: usize = 0;
static mut NEW_CTRL: *mut u8 = std::ptr::null_mut();
#[unsafe(no_mangle)]
unsafe extern "C" fn storage_reserve(table:*mut Table, additional:usize, seed:*const u64, mode:u8) {
    unsafe {
        assert_eq!(additional,1); assert_eq!(mode,1);
        assert_eq!(seed,&raw const (*table).seed);
        assert_eq!((*table).growth,0);
        CALLS += 1;
        // Explicit boundary fixture: the callee publishes a new control pointer.
        (*table).ctrl=NEW_CTRL; (*table).mask=127; (*table).growth=11;
    }
}
fn next<'a>(it:&mut impl Iterator<Item=&'a str>)->u64 {
    u64::from_str_radix(it.next().unwrap(),16).unwrap()
}
fn main() {
    let mut input=String::new();io::stdin().read_to_string(&mut input).unwrap();
    for line in input.lines() {
        let mut it=line.split_whitespace();
        let b=next(&mut it) as usize;let seed=next(&mut it);let global=next(&mut it);let growth=next(&mut it) as usize;
        assert!(b.is_power_of_two() && (b==1 || b>=4));
        let mut key=[0;4]; for k in &mut key {*k=next(&mut it)}
        // 8-byte aligned payload/control allocation with 16-byte guards.
        let total=16+104*b+b+16+16;
        let mut allocation=vec![0xa5a5a5a5a5a5a5a5u64;total.div_ceil(8)];
        let bytes=unsafe {std::slice::from_raw_parts_mut(allocation.as_mut_ptr().cast::<u8>(),allocation.len()*8)};
        let ctrl_offset=16+104*b;
        let mut count=0;
        for index in 0..b {
            let c=next(&mut it) as u8;bytes[ctrl_offset+index]=c;
            if c<128 {count+=1;}
            for word in 0..4 {
                let value=next(&mut it).to_le_bytes();
                let start=ctrl_offset-104*(index+1)+word*8;
                bytes[start..start+8].copy_from_slice(&value);
            }
        }
        assert!(it.next().is_none());
        bytes[ctrl_offset+b..ctrl_offset+b+16].fill(255);
        for index in 0..b.min(16) {
            bytes[ctrl_offset+b.max(16)+index]=bytes[ctrl_offset+index];
        }
        let before=bytes.to_vec();let ctrl=unsafe {bytes.as_mut_ptr().add(ctrl_offset)};
        let mut replacement=[255u8;144];
        let mut table=Table{ctrl,mask:b-1,growth,items:count,seed};
        let marker=0xabcddcba01234567u64;
        let mut output=[marker;8];
        unsafe {
            GLOBAL_SEED=global; CALLS=0; NEW_CTRL=replacement.as_mut_ptr();
            let out=output.as_mut_ptr().add(1);
            assert_eq!(storage_entry(out,&mut table,&key),out);
            let calls=CALLS;
            assert!(calls<=1);
            assert_eq!(bytes,before);
            assert_eq!(output[0],marker);assert_eq!(output[7],marker);
            assert_eq!(table.seed,seed);assert_eq!(table.items,count);
            assert_eq!(table.ctrl,if calls==1 {replacement.as_mut_ptr()}else{ctrl});
            assert_eq!(table.mask,if calls==1 {127}else{b-1});
            assert_eq!(table.growth,if calls==1 {11}else{growth});
            if output[1]==0 {
                assert_eq!(output[3],(&raw mut table) as u64);
                assert_eq!(&output[4..7],&[marker;3]);
                let end=output[2] as usize;
                assert!(end<=ctrl as usize && ((ctrl as usize)-end)%104==0);
                let index=((ctrl as usize)-end)/104;assert!(index<b);
                println!("hit {index:x} {calls:x}");
            } else {
                assert_eq!(output[1],(&raw mut table) as u64);
                assert_eq!(&output[3..7],&key);
                println!("miss {:x} {calls:x}",output[2]);
            }
        }
    }
}
