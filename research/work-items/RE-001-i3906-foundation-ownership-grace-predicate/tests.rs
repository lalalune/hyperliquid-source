// MIT. Boundary-contract tests; only independently authored Rust is executed.
#[path="predicate.rs"] mod candidate;
use candidate::*;
use std::{cell::RefCell, sync::atomic::{AtomicU32, Ordering}};
const MAX: Stamp = Stamp { date: 0x7fffd6de, seconds: 86399, nanos: 999999999 };
const BASE: Stamp = Stamp { date: 100, seconds: 200, nanos: 300 };
#[no_mangle] static mut START: Lazy = Lazy { value: LazyValue { stamp: BASE }, state: AtomicU32::new(0) };
#[no_mangle] static TABLE: u8 = 0;
#[no_mangle] static LOCATION: u8 = 0;
#[derive(Debug, PartialEq)]
enum Event { Clock, Force, Duration(u64), Time(u32,u32,i64,i32), Date(i32,i32) }
struct Fixture { now: Stamp, initialized: Stamp, duration: (u64,u32), added: Added,
    date: i32, events: Vec<Event>, fail: u8 }
thread_local! { static F: RefCell<Fixture> = RefCell::new(fixture()); }
fn fixture() -> Fixture { Fixture { now: BASE, initialized: BASE, duration: (180,0),
    added: Added { seconds: 380, nanos: 300, carry: 0 }, date: 100, events: vec![], fail: 0 } }
#[no_mangle] fn clock() -> Stamp { F.with(|f| { let mut f=f.borrow_mut(); f.events.push(Event::Clock);
    assert_ne!(f.fail,1,"clock contract failure"); f.now }) }
#[no_mangle] fn duration(s: f64) -> (u64,u32) { F.with(|f| { let mut f=f.borrow_mut();
    f.events.push(Event::Duration(s.to_bits())); f.duration }) }
#[no_mangle] fn add_time(t: &Time,s:i64,n:i32) -> Added { F.with(|f| { let mut f=f.borrow_mut();
    f.events.push(Event::Time(t.seconds,t.nanos,s,n)); f.added }) }
#[no_mangle] fn add_date(d:i32,days:i32) -> i32 { F.with(|f| { let mut f=f.borrow_mut();
    f.events.push(Event::Date(d,days)); f.date }) }
#[no_mangle] unsafe fn force(state:&AtomicU32,ignore:bool,ctx:&mut &mut *mut LazyValue,table:*const u8,loc:*const u8) {
    assert!(ignore); assert_eq!(table,&raw const TABLE); assert_eq!(loc,&raw const LOCATION);
    assert_eq!(state as *const _, &raw const START.state); assert_eq!(**ctx,&raw mut START.value);
    F.with(|f| { let mut f=f.borrow_mut(); f.events.push(Event::Force);
        assert_ne!(f.fail,2,"force contract failure"); (***ctx).stamp=f.initialized; });
    state.store(0,Ordering::Release);
}
fn run(f:Fixture,state:u32) -> (bool,Vec<Event>) {
    unsafe { START.value.stamp=BASE; (*(&raw const START.state)).store(state,Ordering::Relaxed); }
    F.with(|cell| *cell.borrow_mut()=f);
    let result=unsafe { candidate::grace_predicate() };
    (result,F.with(|cell| std::mem::take(&mut cell.borrow_mut().events)))
}
fn less(a:Stamp,b:Stamp)->bool { if a.date!=b.date {a.date<b.date}
    else if a.seconds!=b.seconds {a.seconds<b.seconds} else {a.nanos<b.nanos} }
#[test]
fn complete_boundary_contract() {
    assert_eq!(std::mem::size_of::<Stamp>(),12);
    assert_eq!(std::mem::offset_of!(Lazy,state),16);
    assert_eq!(std::mem::size_of::<Lazy>(),24);
    assert_eq!(std::mem::offset_of!(Added,carry),8);
    let mut count=0;
    // Test every nonzero Once state through the same branch, including poison-like
    // and invalid values. The opaque helper decides which of those can return.
    for state in [0,1,2,3,4,u32::MAX] {
        let mut f=fixture(); f.initialized=Stamp {date:200,seconds:500,nanos:600};
        let (_,events)=run(f,state);
        let (d,s,n)=if state==0 {(100,200,300)} else {(200,500,600)};
        let mut want=vec![Event::Clock]; if state!=0 {want.push(Event::Force);}
        want.extend([Event::Duration(180f64.to_bits()),Event::Time(s,n,180,0),Event::Date(d,0)]);
        assert_eq!(events,want); count+=1;
    }
    // Full conversion saturation boundary, independent u128 arithmetic oracle.
    for pair in [(0,0),(180,0),(9223372036,854775806),(9223372036,854775807),
        (9223372036,854775808),(u64::MAX,u32::MAX)] {
        let mut f=fixture(); f.duration=pair;
        let (_,events)=run(f,0);
        let total=u128::from(pair.0)*1_000_000_000+u128::from(pair.1);
        let total=std::cmp::min(total,i64::MAX as u128);
        assert_eq!(events[2],Event::Time(200,300,(total/1_000_000_000) as i64,(total%1_000_000_000) as i32)); count+=1;
    }
    // Both guards, both signs, date-failure fallback, and mixed signedness.
    let carries=[i64::MIN,-9223372036854776,-9223372036854775,-185542587273600,
        -185542587273599,-86401,-86400,-86399,-1,0,1,86399,86400,86401,
        185542587187199,185542587187200,9223372036854775,9223372036854776,i64::MAX];
    let now_cases=[Stamp {date:i32::MIN,seconds:u32::MAX,nanos:u32::MAX},
        Stamp {date:100,seconds:379,nanos:u32::MAX}, Stamp {date:100,seconds:380,nanos:299},
        Stamp {date:100,seconds:380,nanos:300},Stamp {date:100,seconds:380,nanos:301},
        Stamp {date:100,seconds:u32::MAX,nanos:0}, MAX,
        Stamp {nanos:MAX.nanos-1,..MAX},Stamp {nanos:1_000_000_000,..MAX},
        Stamp {date:i32::MAX,seconds:0,nanos:0}];
    for carry in carries { for date in [0,100,-100] { for now in now_cases {
        let mut f=fixture(); f.added.carry=carry; f.date=date; f.now=now;
        let admissible=(-185542587273599..=185542587187199).contains(&carry);
        let expected=if admissible && date!=0 {Stamp {date,seconds:380,nanos:300}} else {MAX};
        let (got,events)=run(f,0); assert_eq!(got,less(now,expected));
        assert_eq!(events.iter().any(|e|matches!(e,Event::Date(..))),admissible);
        if admissible {assert_eq!(events.last(),Some(&Event::Date(100,(carry/86400) as i32)));}
        count+=1;
    }}}
    // Normal clock return precedes forcing. A failed contract propagates and
    // cannot be silently converted into false or a fabricated timestamp.
    for fail in [1,2] {
        let mut f=fixture(); f.fail=fail;
        let got=std::panic::catch_unwind(||run(f,3)); assert!(got.is_err());
        F.with(|f|assert_eq!(f.borrow().events,if fail==1 {vec![Event::Clock]} else {vec![Event::Clock,Event::Force]})); count+=1;
    }
    println!("PASS: {count} contracted predicate cases; captured code not executed");
}
