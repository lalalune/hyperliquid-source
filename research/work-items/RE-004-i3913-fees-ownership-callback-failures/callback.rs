// SPDX-License-Identifier: MIT
// Independently authored effect model of 0x371fb10. No captured code executes.
// External outcomes are inputs; this does not implement unwinding or allocation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Record(pub [Option<u64>; 4]);
#[derive(Clone, Copy, Debug)]
pub struct Inputs {
    pub capture: u8, pub high: u64, pub low: u64,
    pub adapter_panics: bool, pub old_drop_panics: bool,
    pub wake_panics: bool, pub registry_drop_panics: bool,
    pub pin: bool, pub refs: u64, pub latch: u64,
    pub global_panics: u64, pub thread_panics: u64,
    pub old: Record, pub fresh: Record, pub caught: [u64; 2],
}
#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    Consume(u8), MissingCapture, SubtractionFailure,
    Adapter {span: u64, queued: u8, capture: u8}, Catch,
    Counters(u64,u64), ClearThreadFlag, DropOld, Publish,
    Pin(u64), Exchange(u64), Wake, Unpin(u64), DropRegistry, Trap, Terminate,
}
#[derive(Debug)]
pub struct Output {
    pub capture: u8, pub result: Record, pub global: u64, pub thread: u64,
    pub thread_flag_cleared: bool, pub refs: u64, pub latch: u64,
    pub events: Vec<Event>, pub terminated: bool,
}
fn terminate(o: &mut Output) { o.events.push(Event::Terminate); o.terminated = true; }
// A complete effect-level callback transition. DropOld abstracts the already
// recovered single-result destructor and its allocation cleanup on unwind.
#[inline(never)]
#[no_mangle]
pub fn callback_transition(i: Inputs) -> Output {
    let mut o = Output { capture: 2, result: i.old, global: i.global_panics,
        thread: i.thread_panics, thread_flag_cleared: false,
        refs: i.refs, latch: i.latch, events: vec![Event::Consume(i.capture)], terminated: false };
    if i.capture == 2 {
        o.events.push(Event::MissingCapture);
        terminate(&mut o); return o;
    }
    let caught = match i.high.checked_sub(i.low) {
        None => { o.events.push(Event::SubtractionFailure); true },
        Some(span) => {
            o.events.push(Event::Adapter {span, queued: 1, capture: i.capture});
            i.adapter_panics
        }
    };
    let fresh = if caught {
        o.events.push(Event::Catch);
        o.global = o.global.wrapping_sub(1); o.thread = o.thread.wrapping_sub(1);
        o.events.push(Event::Counters(o.global, o.thread));
        o.thread_flag_cleared = true; o.events.push(Event::ClearThreadFlag);
        // R13 is not assigned on the catch landing; do not invent word 3.
        Record([Some(5), Some(i.caught[0]), Some(i.caught[1]), None])
    } else { i.fresh };
    o.events.push(Event::DropOld);
    // Even a destructor panic publishes the newly computed record before
    // AbortIfPanic. Its allocation cleanup is an external obligation.
    o.result = fresh; o.events.push(Event::Publish);
    if i.old_drop_panics { terminate(&mut o); return o; }
    if i.pin {
        o.refs = o.refs.wrapping_add(1); o.events.push(Event::Pin(o.refs));
        // INC; JLE uses OF as well as SF/ZF. MAX_SIGNED -> MIN_SIGNED passes.
        if (i.refs as i64) < 0 { o.events.push(Event::Trap); o.terminated=true; return o; }
    }
    o.latch = 3; o.events.push(Event::Exchange(i.latch));
    let wake_failed = if i.latch == 2 { o.events.push(Event::Wake); i.wake_panics } else { false };
    let mut drop_failed = false;
    if i.pin {
        o.refs = o.refs.wrapping_sub(1); o.events.push(Event::Unpin(o.refs));
        if o.refs == 0 { o.events.push(Event::DropRegistry); drop_failed = i.registry_drop_panics; }
    }
    if wake_failed || drop_failed { terminate(&mut o); }
    o
}
#[cfg(test)]
mod tests {
    use super::*;
    fn input() -> Inputs { Inputs { capture:1, high:9,low:4,adapter_panics:false,
        old_drop_panics:false,wake_panics:false,registry_drop_panics:false,
        pin:true,refs:7,latch:2,global_panics:3,thread_panics:1,
        old:Record([Some(3),None,None,None]),fresh:Record([Some(2),Some(11),Some(22),Some(33)]),caught:[101,202] } }
    fn at(o:&Output, e:Event)->usize {o.events.iter().position(|x| *x==e).unwrap()}
    #[test] fn ordinary_order() {
        let i=input();let o=callback_transition(i);
        assert_eq!(o.events,vec![Event::Consume(1),Event::Adapter{span:5,queued:1,capture:1},Event::DropOld,Event::Publish,
            Event::Pin(8),Event::Exchange(2),Event::Wake,Event::Unpin(7)]);
        assert_eq!(o.result,i.fresh);assert_eq!(o.capture,2);assert!(!o.terminated);
    }
    #[test] fn missing_capture_is_not_caught() {
        let mut i=input();i.capture=2;i.high=0;i.low=1;i.adapter_panics=true;
        let o=callback_transition(i);
        assert_eq!(o.events,vec![Event::Consume(2),Event::MissingCapture,Event::Terminate]);
        assert_eq!(o.result,i.old);assert_eq!((o.global,o.thread,o.latch,o.refs),(3,1,2,7));
    }
    #[test] fn subtraction_and_adapter_failures_are_caught() {
        for subtraction in [false,true] {
            let mut i=input();i.adapter_panics=!subtraction;
            if subtraction {i.high=0;i.low=1;}
            let o=callback_transition(i);assert!(!o.terminated);
            assert_eq!(o.result,Record([Some(5),Some(101),Some(202),None]));
            assert_eq!((o.global,o.thread),(2,0));assert!(o.thread_flag_cleared);
            assert!(at(&o,Event::Catch)<at(&o,Event::DropOld));
            assert!(at(&o,Event::Publish)<at(&o,Event::Wake));
        }
    }
    #[test] fn cleanup_failures_publish_but_do_not_complete() {
        for caught in [false,true] {
            let mut i=input();i.adapter_panics=caught;i.old_drop_panics=true;
            i.old=Record([Some(5),Some(90),Some(91),None]);
            let o=callback_transition(i);assert!(o.terminated);
            assert_eq!(o.latch,2);assert_eq!(o.refs,7);
            assert!(at(&o,Event::DropOld)<at(&o,Event::Publish));
            assert_eq!(o.events.last(),Some(&Event::Terminate));
            assert!(!o.events.iter().any(|e|matches!(e,Event::Exchange(_)|Event::Pin(_)|Event::Wake)));
        }
    }
    #[test] fn wake_failure_unpins_before_termination() {
        for pin in [false,true] {
            let mut i=input();i.pin=pin;i.wake_panics=true;
            let o=callback_transition(i);assert!(o.terminated);assert_eq!(o.latch,3);
            assert_eq!(o.refs,7);assert!(at(&o,Event::Publish)<at(&o,Event::Wake));
            assert_eq!(o.events.iter().filter(|e|matches!(e,Event::Unpin(_))).count(),usize::from(pin));
        }
        let mut i=input();i.refs=0;i.registry_drop_panics=true;
        let o=callback_transition(i);assert!(o.terminated);
        assert!(at(&o,Event::Unpin(0))<at(&o,Event::DropRegistry));
    }
    #[test] fn integer_and_capture_boundary_matrix() {
        let vals=[0,1,2,3,4,u32::MAX as u64, i64::MAX as u64,1u64<<63,u64::MAX];
        let mut n=0;
        for capture in [0,1,2,3,255] { for high in vals {for low in vals {for latch in vals {
            let mut i=input();i.capture=capture;i.high=high;i.low=low;i.latch=latch;
            let o=callback_transition(i);
            assert_eq!(o.events.contains(&Event::Catch),capture!=2 && high<low);
            assert_eq!(o.events.contains(&Event::Wake),capture!=2 && latch==2);
            assert_eq!(o.capture,2);n+=1;
        }}}} assert_eq!(n,3645);
        for refs in vals {
            let mut i=input();i.refs=refs;let o=callback_transition(i);
            let result=refs.wrapping_add(1);
            let zf=result==0;let sf=result>>63!=0;let of=refs==i64::MAX as u64;
            assert_eq!(o.terminated,zf || sf!=of);
            if !o.terminated {assert_eq!(o.refs,refs);assert_eq!(o.latch,3);}
            else {assert_eq!(o.refs,refs.wrapping_add(1));assert_eq!(o.latch,2);}
        }
        for global in vals {for thread in vals {
            let mut i=input();i.adapter_panics=true;i.global_panics=global;i.thread_panics=thread;
            let o=callback_transition(i);assert_eq!(o.global,global.wrapping_sub(1));assert_eq!(o.thread,thread.wrapping_sub(1));
        }}
    }
}
