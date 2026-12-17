// MIT. Synthetic helpers test the wrapper contract, never captured code.
#[path="helper.rs"] mod helper;
use helper::*;
use std::sync::Mutex;
static STATE: Mutex<(usize, &'static str, Vec<&'static str>)> = Mutex::new((0,"",Vec::new()));
fn event(s: &'static str) { let fail = { let mut g=STATE.lock().unwrap(); g.2.push(s); g.1==s }; if fail { panic!("synthetic {s}"); } }
#[no_mangle] unsafe extern "C" fn small_sort(_:usize,n:usize,start:usize,_:*mut *mut u8) { assert!((2..21).contains(&n)); assert_eq!(start,1); event("small"); }
#[no_mangle] unsafe extern "C-unwind" fn large_sort(_:usize,n:usize,_:*mut *mut u8) { assert!(n>=21); event("large"); }
#[no_mangle] unsafe extern "C-unwind" fn dedup(h:*mut Header) { event("dedup"); (*h).length=STATE.lock().unwrap().0; }
#[no_mangle] unsafe extern "C-unwind" fn tree(out:*mut usize,it:*mut Four) { event("tree"); let v=(*it).0; assert_eq!(v[0],0x1000); assert_eq!(v[1],v[0]); assert_eq!(v[2],200); assert_eq!(v[3],0x1000+48*STATE.lock().unwrap().0); for i in 0..3 { out.add(i).write(900+i); } }
#[no_mangle] unsafe extern "C-unwind" fn shrink(h:*mut Four,min:usize) { event("shrink"); assert_eq!(min,0); assert_eq!((*h).0,[200,0x1000,0,STATE.lock().unwrap().0]); (*h).0[0]=(*h).0[3]; (*h).0[1]=0x2000; }
#[no_mangle] unsafe extern "C" fn drop_input(h:*mut Header) { assert_eq!((*h).pointer,0x1000); event("drop_input"); }
#[no_mangle] unsafe extern "C" fn drop_deque(h:*mut Four) { assert_eq!((*h).0[2],0); event("drop_deque"); }
fn setup(post:usize, fail:&'static str) { *STATE.lock().unwrap()=(post,fail,vec![]); }
#[test] fn boundaries_and_post_dedup_threshold() {
 for n in [0,1,2,20,21,63,64,65,128,200] { for post in [0,1,2,20,21,63,64,65,128,200] { if post>n {continue;}
 setup(post,""); let mut h=Header{capacity:200,pointer:0x1000,length:n}; let mut out=Four([77;4]);
 unsafe { choose_representation(&mut out,&mut h); }
 let mut expected=vec![]; if n>=2 {expected.push(if n<21 {"small"} else {"large"});} expected.push("dedup"); expected.push(if post>64 {"tree"} else {"shrink"});
 assert_eq!(STATE.lock().unwrap().2,expected);
 assert_eq!(out.0,if post>64 {[1<<63,900,901,902]} else {[post,0x2000,0,post]});
 }}
}
#[test] fn unwind_ownership() {
 for (n,post,fail,drop) in [(65,65,"large",Some("drop_input")),(1,1,"dedup",Some("drop_input")),(65,64,"shrink",Some("drop_deque")),(65,65,"tree",None)] {
 setup(post,fail); let mut h=Header{capacity:200,pointer:0x1000,length:n}; let mut out=Four([77;4]);
 assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {choose_representation(&mut out,&mut h)})).is_err());
 assert_eq!(out.0,[77;4]); let g=STATE.lock().unwrap(); let drops:Vec<_>=g.2.iter().filter(|s|s.starts_with("drop_")).copied().collect(); assert_eq!(drops,drop.into_iter().collect::<Vec<_>>());
 }
}
#[test] fn layout_and_sentinel() {
 assert_eq!(std::mem::size_of::<Header>(),24); assert_eq!(std::mem::size_of::<Four>(),32);
 for x in [0u64,1,64,(1<<63)-1,1<<63,(1<<63)+1,u64::MAX] { assert_eq!((x as i64).overflowing_neg().1,x==1<<63); }
}
