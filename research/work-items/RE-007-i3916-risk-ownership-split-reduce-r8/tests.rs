use super::*;
use std::cell::RefCell;
use std::ptr::null_mut;
#[derive(Default)]
struct State { events: Vec<String>, tls: Vec<usize>, slot: usize, registry: usize, pair: Option<Pair>, seen: Vec<usize> }
thread_local! { static STATE: RefCell<State> = RefCell::new(State::default()); }
fn event(s: String) { STATE.with(|x| x.borrow_mut().events.push(s)); }
#[unsafe(no_mangle)] unsafe extern "C-unwind" fn fold(out: *mut Vector, input: *const Folder, begin: *const u64, end: *const u64) {
    assert_eq!(((*input).cap,(*input).data,(*input).len),(0,8,0));
    event(format!("fold:{}:{}",end as usize-begin as usize,(*input).capture));
    out.write(Vector { cap: 0, data: 8, len: 0 });
}
#[unsafe(no_mangle)] unsafe extern "C-unwind" fn complete(out: *mut List, _: *const Vector) { event("complete".into()); out.write(empty()); }
#[unsafe(no_mangle)] unsafe extern "C-unwind" fn worker_slot(z: usize) -> *const *const u8 { assert_eq!(z,0); event("slot".into()); STATE.with(|x| &x.borrow().slot as *const usize as _) }
#[unsafe(no_mangle)] unsafe extern "C-unwind" fn global_registry() -> *const *const u8 { event("global".into()); STATE.with(|x| &x.borrow().registry as *const usize as _) }
#[unsafe(no_mangle)] unsafe extern "C-unwind" fn read_worker_tls() -> *const u8 { event("tls".into()); STATE.with(|x| x.borrow_mut().tls.remove(0) as _) }
unsafe fn result(out: *mut Pair, c: *const Closure) {
    let c=&*c;
    assert_eq!(c.half,c.left_total); assert_eq!(c.budget,c.left_budget);
    assert_eq!(c.capture,c.left_capture); assert_eq!(c.left_len,*c.half);
    assert_eq!(c.right as usize,c.left as usize+8*c.left_len);
    STATE.with(|x| { let mut x=x.borrow_mut(); x.seen=vec![*c.total,*c.half,*c.budget,c.right_len,c.capture]; out.write(x.pair.take().unwrap()); });
}
#[unsafe(no_mangle)] unsafe extern "C-unwind" fn join(out: *mut Pair,c: *const Closure,w: *const u8,f: u8) { assert!(!w.is_null());assert_eq!(f,0);event("join".into());result(out,c); }
#[unsafe(no_mangle)] unsafe extern "C-unwind" fn cold(out: *mut Pair,r: *const u8,c: *const Closure) { STATE.with(|x| assert_eq!(r as usize,x.borrow().registry+0x80));event("cold".into());result(out,c); }
#[unsafe(no_mangle)] unsafe extern "C-unwind" fn cross(out: *mut Pair,r: *const u8,w: *const u8,c: *const Closure) { assert!(!w.is_null());STATE.with(|x| assert_eq!(r as usize,x.borrow().registry+0x80));event("cross".into());result(out,c); }
#[unsafe(no_mangle)] unsafe extern "C-unwind" fn free_sized(p: *mut u8,n: usize,f:u32) { assert!(!p.is_null());assert_eq!(f,0); event(format!("free:{n}")); }
#[unsafe(no_mangle)] unsafe extern "C-unwind" fn bad_split() -> ! { event("bad_split".into()); panic!("split exceeds slice") }
fn empty()->List { List {head:null_mut(),tail:null_mut(),len:0} }
fn node(cap:usize)->Node { Node {cap,data:8usize as _,len:0,next:null_mut(),prev:null_mut()} }
fn setup(tls:Vec<usize>,slot:usize,registry:usize,pair:Pair) { STATE.with(|x| *x.borrow_mut()=State {tls,slot,registry,pair:Some(pair),..Default::default()}); }
unsafe fn run(total:usize,stolen:u8,budget:usize,min:usize,len:usize)->List {
    let mut out=empty();let ids=[0u64;32];
    mark_split_reduce(&mut out,total,stolen,budget,min,ids.as_ptr(),len,77);out
}
#[test] fn leaf_priority_and_budget_boundaries() { unsafe {
    for (total,min,stolen,budget,len) in [(1,1,1,9,7),(8,5,255,8,3),(8,1,0,0,8),(0,1,1,0,0)] {
        setup(vec![],0,0,Pair{left:empty(),right:empty()}); run(total,stolen,budget,min,len);
        STATE.with(|x| assert_eq!(x.borrow().events,vec![format!("fold:{}:77",len*8),"complete".into()]));
    }
} }
#[test] fn budget_reset_and_all_dispatch_routes() { unsafe {
    let mut registry=[0usize;66]; registry[0x208/8]=7;
    let rp=registry.as_ptr() as usize;
    let mut worker=[0usize;35];worker[0x110/8]=rp; let wp=worker.as_ptr() as usize;
    let other=[0usize;35];let op=other.as_ptr() as usize;
    for (stolen,budget,slot,want) in [(0,1,0,0),(0,usize::MAX,0,usize::MAX/2),(1,0,wp,7),(2,12,0,7),(255,20,wp,10)] {
        for (tls,route) in [(vec![wp],"join"),(vec![0,0],"cold"),(vec![0,wp],"join"),(vec![0,op],"cross")] {
            setup(tls,slot,rp,Pair{left:empty(),right:empty()});run(9,stolen,budget,4,11);
            STATE.with(|x| {let x=x.borrow();assert_eq!(x.seen,[9,4,want,7,77]); assert_eq!(x.events.last().unwrap(),route); assert_eq!(x.events.iter().filter(|s| *s=="slot").count(),usize::from(stolen!=0));});
        }
    }
} }
#[test] fn subtraction_failure_precedes_dispatch() { unsafe {
    setup(vec![],0,0,Pair{left:empty(),right:empty()});
    let r=std::panic::catch_unwind(||run(10,0,1,1,4));assert!(r.is_err());
    STATE.with(|x| assert_eq!(x.borrow().events,["bad_split"]));
} }
#[test] fn reduce_links_empty_sides_and_wrapped_length() { unsafe {
    let mut a=node(0);let mut b=node(0);
    let l=List{head:&mut a,tail:&mut a,len:usize::MAX};let r=List{head:&mut b,tail:&mut b,len:2};
    for (left,right,want) in [(empty(),r,r),(l,empty(),l),(l,r,List{head:l.head,tail:r.tail,len:1})] {
        setup(vec![8],0,0,Pair{left,right});assert_eq!(run(2,0,1,1,2),want);
    }
    assert_eq!(a.next,&mut b as *mut Node);assert_eq!(b.prev,&mut a as *mut Node);
} }
#[test] fn retained_head_cleanup_checks_capacity_and_backlink() { unsafe {
    let mut a=node(0);let mut b=node(usize::MAX);a.next=&mut b;b.prev=&mut a;
    let l=List{head:&mut a,tail:null_mut(),len:2};
    setup(vec![8],0,0,Pair{left:l,right:empty()});assert_eq!(run(2,0,1,1,2),empty());
    assert!(b.prev.is_null());
    STATE.with(|x| assert_eq!(x.borrow().events,vec!["tls".into(),"join".into(),"free:40".into(),format!("free:{}",usize::MAX.wrapping_mul(24)),"free:40".into()]));
} }

#[test] fn layouts() {
    assert_eq!(std::mem::size_of::<List>(),24);
    assert_eq!(std::mem::size_of::<Vector>(),24);
    assert_eq!(std::mem::size_of::<Folder>(),32);
    assert_eq!(std::mem::size_of::<Pair>(),48);
    assert_eq!(std::mem::size_of::<Closure>(),88);
    assert_eq!(std::mem::size_of::<Node>(),40);
    assert_eq!(std::mem::offset_of!(Node,next),24);
    assert_eq!(std::mem::offset_of!(Node,prev),32);
}
