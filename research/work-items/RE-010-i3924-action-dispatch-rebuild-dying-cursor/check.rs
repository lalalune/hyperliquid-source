extern crate probe;
use probe::{Cursor, Handle, dying_next};
use std::{cell::RefCell, collections::BTreeMap};
thread_local! { static RELEASES: RefCell<Vec<(usize,usize,usize)>> = const {RefCell::new(Vec::new())}; }
#[unsafe(no_mangle)]
extern "C" fn release_node(n:*mut u8, size:usize, flags:usize) {
    RELEASES.with(|r| { let mut r=r.borrow_mut(); assert!(!r.iter().any(|x|x.0==n as usize), "double release"); r.push((n as usize,size,flags)); });
    unsafe {std::ptr::write_bytes(n, 0xed, size);}
}
#[unsafe(no_mangle)]
extern "C" fn cursor_failure(kind:usize)->! { std::process::exit(70+kind as i32) }
struct Tree { nodes:Vec<Box<[u64;74]>>, expected:Vec<(usize,usize,usize)>, sizes:BTreeMap<usize,usize>, order:Vec<usize>, sparse:bool }
impl Tree {
    fn build(&mut self,h:usize,fan:usize,p:*mut u8,pi:usize)->*mut u8 {
        let mut b=Box::new([0u64;74]); let n=b.as_mut_ptr().cast::<u8>();
        let keys=if h==0 {fan} else if self.sparse {0} else {fan.min(2)};
        unsafe {n.cast::<*mut u8>().write(p); n.add(0x1ec).cast::<u16>().write(pi as u16);n.add(0x1ee).cast::<u16>().write(keys as u16);}
        self.nodes.push(b);self.sizes.insert(n as usize,if h==0 {496}else{592});
        for i in 0..=keys {
            if h>0 {let c=self.build(h-1,fan,n,i); unsafe {n.add(0x1f0+i*8).cast::<*mut u8>().write(c);}}
            if i<keys {self.expected.push((n as usize,h,i));}
        }
        self.order.push(n as usize);
        n
    }
}
fn main(){
    let mode=std::env::args().nth(1);
    let mut total=0; let mut shapes=0;
    for h in 0..=9 { for fan in 0..=11 {
        // Deep sparse trees exercise the remainder/eight-level descent boundary.
        if (h>0 && fan>3) || (h>4 && fan>1) {continue;}
        shapes+=1;
        let mut t=Tree{nodes:vec![],expected:vec![],sizes:BTreeMap::new(),order:vec![],sparse:h>4};
        let root=t.build(h,fan,std::ptr::null_mut(),0);
        let mut c=Cursor{tag:1,node:std::ptr::null_mut(),height:root as usize,index:h,back:[21,22,23,24],remaining:t.expected.len()};
        let mut out=Handle{node:std::ptr::null_mut(),height:777,index:888};
        RELEASES.with(|r|r.borrow_mut().clear());
        if mode.as_deref()==Some("bad-tag") {c.tag=2;c.remaining=1;unsafe{dying_next(&mut out,&mut c)};panic!("missing failure");}
        if mode.as_deref()==Some("missing-parent") {c.node=root;c.height=0;c.index=99;c.remaining=1;unsafe{dying_next(&mut out,&mut c)};panic!("missing failure");}
        for (rank,&wanted) in t.expected.iter().enumerate(){
            // Positive low-u32 tag test; exhaustion uses full-width tag separately.
            if rank>0 {c.tag=0x1_0000_0001;}
            unsafe{dying_next(&mut out,&mut c)};
            assert_eq!((out.node as usize,out.height,out.index),wanted);
            assert_eq!(c.remaining,t.expected.len()-rank-1);assert_eq!(c.back,[21,22,23,24]);
            assert!(!RELEASES.with(|r|r.borrow().iter().any(|x|x.0==out.node as usize)));
            c.tag=1;total+=1;
        }
        let saved=(out.height,out.index);unsafe{dying_next(&mut out,&mut c)};
        assert!(out.node.is_null());assert_eq!((out.height,out.index),saved);assert_eq!(c.tag,0);
        RELEASES.with(|r|{let r=r.borrow();assert_eq!(r.len(),t.nodes.len());assert_eq!(r.iter().map(|x|x.0).collect::<Vec<_>>(),t.order);for &(n,s,f) in r.iter(){assert_eq!(s,t.sizes[&n]);assert_eq!(f,0);}});
        // Repeated exhausted calls cannot release twice, even with stale node words.
        unsafe{dying_next(&mut out,&mut c)};assert!(out.node.is_null());
    }}
    for tag in [0,2,0x1_0000_0001,u64::MAX] {
        let mut c=Cursor{tag,node:1usize as *mut u8,height:usize::MAX,index:usize::MAX,back:[0;4],remaining:0};
        let mut out=Handle{node:1usize as *mut u8,height:777,index:888};
        unsafe{dying_next(&mut out,&mut c)};assert!(out.node.is_null());assert_eq!((out.height,out.index),(777,888));assert_eq!(c.tag,0);
    }
    println!("PASS {total} yielded handles; {shapes} tree shapes; release-size/count/uniqueness; exhausted poison controls; low32/full64 tag distinction");
}
