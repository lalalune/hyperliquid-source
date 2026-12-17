// MIT; executes only independently authored Rust with recording boundary mocks.
#[path = "helper.rs"] mod helper;
use helper::{Stamp, Difference};
use std::sync::Mutex;
use std::io::{self, BufRead};
struct State { now: Stamp, start: Stamp, tag:u64, sec:u64, ns:u32, calls:Vec<u8>, fail:u8 }
static STATE: Mutex<State> = Mutex::new(State { now:Stamp{seconds:0,nanos:0}, start:Stamp{seconds:0,nanos:0}, tag:0,sec:0,ns:0,calls:Vec::new(),fail:0 });
#[no_mangle]
fn clock_sample(id:i32)->Stamp {
    assert_eq!(id,1);
    let mut s=STATE.lock().unwrap(); s.calls.push(1);
    let fail=s.fail==1; let now=s.now; drop(s);
    assert!(!fail,"clock contract failure"); now
}
#[no_mangle]
unsafe fn difference(out:*mut Difference, now:*const Stamp, start:*const Stamp) {
    let mut s=STATE.lock().unwrap(); s.calls.push(2);
    assert_eq!(*now,s.now); assert_eq!(*start,s.start); assert_ne!(now,start);
    let fail=s.fail==2;
    if !fail { out.write(Difference {tag:s.tag,seconds:s.sec,nanos:s.ns}); }
    drop(s); assert!(!fail,"difference contract failure");
}
fn main() {
    assert_eq!(std::mem::size_of::<Stamp>(),16);
    assert_eq!(std::mem::offset_of!(Stamp,nanos),8);
    assert_eq!(std::mem::size_of::<Difference>(),24);
    assert_eq!(std::mem::offset_of!(Difference,seconds),8);
    assert_eq!(std::mem::offset_of!(Difference,nanos),16);
    let mut count=0;
    for line in io::stdin().lock().lines() {
        let line=line.unwrap(); let v:Vec<_>=line.split_whitespace().collect();
        let start=Stamp{seconds:v[0].parse().unwrap(),nanos:v[1].parse().unwrap()};
        *STATE.lock().unwrap()=State{now:Stamp{seconds:v[2].parse().unwrap(),nanos:v[3].parse().unwrap()},start,tag:v[4].parse().unwrap(),sec:v[5].parse().unwrap(),ns:v[6].parse().unwrap(),calls:vec![],fail:0};
        let expected=u64::from_str_radix(v[7],16).unwrap();
        let got=unsafe{helper::elapsed(start.seconds,start.nanos)};
        assert_eq!(got.to_bits(),expected,"case {count}");
        assert_eq!(STATE.lock().unwrap().calls,vec![1,2]); count+=1;
    }
    std::panic::set_hook(Box::new(|_|{}));
    for fail in [1,2] {
        {let mut s=STATE.lock().unwrap();s.fail=fail;s.calls.clear();s.start=Stamp{seconds:0,nanos:0};}
        assert!(std::panic::catch_unwind(||unsafe{helper::elapsed(0,0)}).is_err());
        assert_eq!(STATE.lock().unwrap().calls,if fail==1{vec![1]}else{vec![1,2]});
    }
    println!("PASS {count} ABI/result vectors; layout, call order and two unwind boundaries");
}
