#[path="implementation.rs"] mod recovered;
use recovered::*;
use std::io::{self, BufRead};
#[no_mangle]
fn raw_words(out: &mut Vec<[u8;32]>, raw: *const RawToken) {
    let raw = unsafe { &*raw };
    assert_eq!(raw.tag, 0x1234);
    out.push([raw.payload[0] as u8;32]);
}
fn parse<'a>(it: &mut impl Iterator<Item=&'a str>, keep: &mut Vec<Box<RawToken>>) -> Head {
    let tag: u32 = it.next().unwrap().parse().unwrap();
    let n: u32 = it.next().unwrap().parse().unwrap();
    let h = match tag {
        0 | 2 => {
            let b = Box::new(RawToken {tag:0x1234,payload:[n as u64,0,0,0]});
            let p = &*b as *const RawToken; keep.push(b);
            if tag==0 {Head::Static(n,p)} else {Head::Dynamic(n,p)}
        },
        1 | 3 | 4 => {
            let c = (0..n).map(|_| parse(it,keep)).collect();
            match tag {1=>Head::StaticGroup(c),3=>Head::DynamicGroup(c),_=>Head::Array(c)}
        }, _=>panic!()
    };
    // Inspect only initialized fields, never enum padding.
    let p=&h as *const Head as *const u8;
    assert_eq!(unsafe{*(p as *const u32)},tag);
    match &h {
        Head::Static(count,raw)|Head::Dynamic(count,raw)=>unsafe {
            assert_eq!(*(p.add(4) as *const u32),*count);
            assert_eq!(*(p.add(8) as *const *const RawToken),*raw);
        },
        Head::StaticGroup(c)|Head::DynamicGroup(c)|Head::Array(c)=>unsafe {
            assert_eq!(*(p.add(16) as *const *const Head),c.as_ptr());
            assert_eq!(*(p.add(24) as *const usize),c.len());
        }
    }; h
}
fn main() {
    assert_eq!(std::mem::size_of::<Head>(),32);
    assert_eq!(std::mem::size_of::<RawToken>(),40);
    for line in io::stdin().lock().lines() {
        let line=line.unwrap();let mut it=line.split_whitespace();
        let offset:u32=it.next().unwrap().parse().unwrap();
        let prefix:usize=it.next().unwrap().parse().unwrap();
        let spare:usize=it.next().unwrap().parse().unwrap();
        let mut keep=Vec::new();let head=parse(&mut it,&mut keep);assert!(it.next().is_none());
        let mut out=Vec::with_capacity(prefix+spare);out.resize(prefix,[0xa5;32]);
        unsafe{write_head(&head,&mut out,offset)};
        for word in out {for b in word {print!("{b:02x}");}}println!();
    }
}
