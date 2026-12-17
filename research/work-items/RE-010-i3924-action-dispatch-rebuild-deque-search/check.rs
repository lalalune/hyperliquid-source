// SPDX-License-Identifier: MIT
mod probe;
use probe::{Deque,Search,deque_search};
fn key(n: usize) -> [u8;20] {
    let mut k=[0u8;20];
    k[..8].copy_from_slice(&(n as u64).to_be_bytes());
    // Include high-bit bytes and variation at the final compared byte.
    for i in 8..19 { k[i]=(n.wrapping_mul(71).wrapping_add(i*29)) as u8; }
    k[19]=(n*13) as u8;k
}
fn main() {
    let mut checks=0;
    for cap in 1..=40 { for len in 0..=cap { for head in 0..cap {
        let keys:Vec<_>=(0..len).map(|i|key(i*2+2)).collect();
        let mut rows=vec![[0xa5u8;48];cap];
        for (i,k) in keys.iter().enumerate(){rows[(head+i)%cap][..20].copy_from_slice(k);}
        let before=rows.clone();
        for head_arg in [head,head+cap] { for q in 0..=len*2+3 {
            let k=key(q);
            let index=keys.iter().position(|x|x>=&k).unwrap_or(len);
            let expected=Search{missing:usize::from(index==len || keys[index]!=k),index};
            let map=Deque{capacity:cap,data:rows.as_ptr().cast(),head:head_arg,len};
            assert_eq!(unsafe{deque_search(&map,k.as_ptr())},expected,"cap {cap} len {len} head {head_arg} q {q}");
            checks+=1;
        }}
        assert_eq!(rows,before);
    }}}
    // Equality selection is rightmost inside a segment, but exactly the first
    // suffix element when the split pivot equals the key.
    for head in 0..9 { for len in 1..=9 {
        let mut rows=vec![[0x6bu8;48];9];
        let k=[0x80;20];for i in 0..len {rows[(head+i)%9][..20].copy_from_slice(&k);}
        let map=Deque{capacity:9,data:rows.as_ptr().cast(),head,len};
        let index=if len>9-head {9-head} else {len-1};
        assert_eq!(unsafe{deque_search(&map,k.as_ptr())},Search{missing:0,index});checks+=1;
    }}
    // Empty path must not read the key or backing allocation.
    let map=Deque{capacity:usize::MAX,data:core::ptr::null(),head:usize::MAX,len:0};
    assert_eq!(unsafe{deque_search(&map,core::ptr::null())},Search{missing:1,index:0});checks+=1;
    // Each byte participates, with unsigned ordering across 0x7f/0x80.
    for pos in 0..20 { for value in [0u8,1,0x7f,0x80,0xfe,0xff] {
        let mut rows=[[0xa5;48];1];let mut k=[0x80;20];rows[0][..20].copy_from_slice(&k);k[pos]=value;
        let map=Deque{capacity:1,data:rows.as_ptr().cast(),head:0,len:1};
        let expected=Search{missing:usize::from(value!=0x80),index:usize::from(value>0x80)};
        assert_eq!(unsafe{deque_search(&map,k.as_ptr())},expected);checks+=1;
    }}
    println!("PASS {checks} search vectors; all heads, one-wrap heads, empty, duplicates, 20-byte unsigned comparisons; allocations unchanged");
}
