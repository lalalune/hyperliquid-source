// MIT. Explicit test-only external boundaries. Runs authored Rust, never the target.
mod candidate;
use candidate::*;
use std::{cell::RefCell, mem::{offset_of, size_of}};
#[derive(Default)]
struct State { calls: Vec<u8>, tag: u16, hit: bool, expected: [usize;9], name: String, dropped: bool }
thread_local! { static STATE: RefCell<State> = RefCell::new(State::default()); }
#[no_mangle]
fn contains(needle: &str, haystack: &str)->bool {
    assert_eq!(needle,"spot");
    STATE.with(|s|{let mut s=s.borrow_mut(); s.calls.push(1); assert_eq!(haystack,s.name);});
    haystack.as_bytes().windows(4).any(|w|w==b"spot")
}
#[no_mangle]
fn lookup(registry:*const u8,name:&str)->LookupResult {
    assert!(registry.is_null());
    STATE.with(|s|{let mut s=s.borrow_mut(); s.calls.push(2);assert_eq!(name,s.name);
    let mut words=[0xdeadbeef01234567;14]; words[0]=(words[0]&!0xffff)|s.tag as u64; LookupResult{words}})
}
#[no_mangle]
unsafe fn dispose(result:*mut LookupResult) {
    STATE.with(|s|{let mut s=s.borrow_mut();s.calls.push(3);assert_ne!(s.tag,0x1a2);
    assert_eq!((*result).words[0] as u16,s.tag);
    assert_eq!((*result).words[0]>>16,0xdeadbeef0123);
    assert!((&(*result).words)[1..].iter().all(|&w|w==0xdeadbeef01234567));s.dropped=true;});
}
#[no_mangle]
unsafe fn find_name(iter:*mut [usize;9],name:&&str,_output:*mut u8)->bool {
    STATE.with(|s|{let mut s=s.borrow_mut(); s.calls.push(4);assert!(s.dropped);
    assert_eq!(*name,s.name);assert_eq!(*iter,s.expected);*iter=[usize::MAX;9];s.hit})
}
fn expected_iter(c:&Context)->[usize;9] {
    if c.mode==1<<63 {
        let tag=usize::from(c.base!=0);
        [tag,0,c.base,c.head,tag,0,c.base,c.head,if tag==0{0}else{c.count}]
    } else {
        // Independent circular-buffer index oracle, for valid capacity/head/count fixtures.
        let start=if c.count==0 {0}else{c.head%c.mode};
        let first_len=c.count.min(c.mode-start);
        let tail=c.count-first_len;
        let end=c.base+(start+first_len)*104;
        [2,c.base+start*104,end,c.base,c.base+tail*104,0,end,c.base,tail]
    }
}
fn main() {
    assert_eq!(size_of::<Pending>(),56);
    assert_eq!(offset_of!(Context,mode),0x188);
    assert_eq!(offset_of!(Context,pending),0x228);
    assert_eq!(offset_of!(Context,pending_count),0x230);
    let mut layouts=vec![];
    for cap in 1..=17 {for head in 0..cap*2 {for count in 0..=cap {layouts.push((cap,0x10000,head,count));}}}
    layouts.extend([(0,0x10000,0,0),(1<<63,0,0,0),(1<<63,0,usize::MAX,usize::MAX),(1<<63,1,0x1234,17),(1<<63,usize::MAX,0x5678,usize::MAX)]);
    let long = [50,51,100,101,4096].map(|n| "x".repeat(n));
    let names: Vec<&str>=["", "a", "spot", "xspoty", "Spot", "spót", "\0", "sp\0ot", "spot\0", "é", "abc", "🦀"].into_iter().chain(long.iter().map(String::as_str)).collect();
    let mut count=0usize;
    for (cap,base,head,n) in layouts {
      for &name in &names {for tag in [0u16,0x1a1,0x1a2,0x1a3,u16::MAX] {for hit in [false,true] {for pattern in 0..4 {
        let items:Vec<&str>=match pattern {0=>vec![],1=>vec!["other",name],2=>vec![name,"other"],_=>vec!["other","longer"]};
        let pending:Vec<Pending>=items.iter().map(|s|Pending{capacity:s.len(),name:s.as_ptr(),len:s.len(),opaque:[u64::MAX;4]}).collect();
        let c=Context{prefix:[0;0x188],mode:cap,base,head,count:n,gap:[0;0x80],pending:pending.as_ptr(),pending_count:pending.len()};
        STATE.with(|s|*s.borrow_mut()=State{tag,hit,expected:expected_iter(&c),name:name.to_owned(),..State::default()});
        let got=unsafe{collision(name,std::ptr::null(),&c)};
        let reserved=name.as_bytes().windows(4).any(|w|w==b"spot");
        let want=reserved||tag==0x1a2||hit||items.contains(&name);
        assert_eq!(got,want);
        STATE.with(|s|assert_eq!(s.borrow().calls,if reserved{vec![1]}else if tag==0x1a2{vec![1,2]}else{vec![1,2,3,4]}));
        count+=1;
      }}}}
    }
    println!("cases={count}; native layout, call order, opaque result copy, iterator projection and scan passed");
}
