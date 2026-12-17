// MIT. Independently authored decision model, not a concurrent mutex or syscall implementation.
// External calls and interleavings are inputs; captured machine code is never executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct State { poisoned: bool, done: bool, sequence: u32 }
#[derive(Debug, PartialEq, Eq)]
enum Event { SlowAcquire, PoisonError, StoreDone, Increment, WakeSequence(u32), Poison, Unlock, WakeMutex(u32) }
#[derive(Clone, Copy)]
struct Sample { global: u64, tls_count: u64 }
fn panicking(s: Sample) -> bool { s.global & 0x7fff_ffff_ffff_ffff != 0 && s.tls_count != 0 }
// Models the normal or unwind guard release once ownership is already established.
fn release(s: &mut State, entry_panicking: bool, after: Sample, old_lock: u32, out: &mut Vec<Event>) {
    if !entry_panicking && panicking(after) { s.poisoned=true; out.push(Event::Poison); }
    out.push(Event::Unlock);
    if old_lock==2 { out.push(Event::WakeMutex(1)); }
}
fn notify(s: &mut State, fast_acquired: bool, before: Sample, after: Sample, old_lock: u32) -> (Vec<Event>, Option<bool>) {
    let mut events=Vec::new();
    if !fast_acquired { events.push(Event::SlowAcquire); }
    let entry=panicking(before);
    if s.poisoned { events.push(Event::PoisonError); return (events,Some(entry)); }
    s.done=true; events.push(Event::StoreDone);
    s.sequence=s.sequence.wrapping_add(1); events.push(Event::Increment);
    events.push(Event::WakeSequence(0x7fff_ffff));
    release(s,entry,after,old_lock,&mut events);
    (events,None)
}
#[cfg(test)] mod tests {
use super::*;
const ZERO: Sample=Sample{global:0,tls_count:0};
#[test] fn notify_order_and_counter_boundaries() {
    for n in [0,1,u32::MAX-1,u32::MAX] {
        for old in [0,1,2,3,u32::MAX] {
            let mut s=State{poisoned:false,done:false,sequence:n};
            let (mut events,guard)=notify(&mut s,true,ZERO,ZERO,old);
            assert_eq!(guard,None);assert!(s.done);assert!(!s.poisoned);
            assert_eq!(s.sequence,if n==u32::MAX {0} else {n+1});
            if old==2 {assert_eq!(events.pop(),Some(Event::WakeMutex(1)));}
            assert_eq!(events,vec![Event::StoreDone,Event::Increment,Event::WakeSequence(0x7fff_ffff),Event::Unlock]);
        }
    }
}
#[test] fn tls_and_global_high_bit_boundaries() {
    for g in [0,1,1<<63,(1<<63)+1,u64::MAX] {
        for tls in [0,1,u64::MAX] {
            let expected=g!=0 && g!=(1<<63) && tls!=0;
            assert_eq!(panicking(Sample{global:g,tls_count:tls}),expected);
            for entry in [false,true] {
                let mut s=State{poisoned:false,done:false,sequence:9};let mut events=vec![];
                release(&mut s,entry,Sample{global:g,tls_count:tls},2,&mut events);
                assert_eq!(s.poisoned,!entry && expected);
                assert!(!s.done);assert_eq!(s.sequence,9);
                let mut want=vec![];if !entry && expected {want.push(Event::Poison);}
                want.extend([Event::Unlock,Event::WakeMutex(1)]);assert_eq!(events,want);
            }
        }
    }
}
#[test] fn poison_error_preserves_completion_and_supplies_guard() {
    let panic=Sample{global:1,tls_count:1};
    for entry in [ZERO,panic] {
        for done in [false,true] {
            let mut s=State{poisoned:true,done,sequence:u32::MAX};
            let old=s;let (mut events,guard)=notify(&mut s,false,entry,panic,2);
            assert_eq!(s,old);assert_eq!(events,vec![Event::SlowAcquire,Event::PoisonError]);
            assert_eq!(guard,Some(entry.tls_count!=0));
            release(&mut s,guard.unwrap(),panic,2,&mut events);
            assert_eq!(events.last(),Some(&Event::WakeMutex(1)));
            assert!(!events.contains(&Event::StoreDone));assert_eq!(s,old);
        }
    }
}
#[test] fn already_done_is_not_an_early_exit() {
    let mut s=State{poisoned:false,done:true,sequence:42};
    let (events,guard)=notify(&mut s,false,ZERO,ZERO,1);
    assert_eq!(guard,None);assert_eq!(s.sequence,43);
    assert_eq!(events,vec![Event::SlowAcquire,Event::StoreDone,Event::Increment,Event::WakeSequence(0x7fff_ffff),Event::Unlock]);
}
}
