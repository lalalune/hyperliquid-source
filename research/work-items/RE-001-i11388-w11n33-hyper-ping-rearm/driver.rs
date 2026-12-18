// SPDX-License-Identifier: MIT
mod helper;
use helper::{Activity, TimerState};
use std::io::{self, BufRead};
#[derive(Debug)]
struct Failure(u8);
#[no_mangle]
unsafe fn fail(message: *const u8, len:usize, _: &'static helper::Location) -> ! {
    let m=std::slice::from_raw_parts(message,len);
    let code=match m {
        b"keep_alive expects last_read_at" => 2,
        b"overflow when adding duration to instant" => 3,
        _ => panic!("unexpected panic message"),
    };
    std::panic::panic_any(Failure(code))
}
#[no_mangle]
unsafe fn reset_timer(timer: *mut u8, secs:i64, nanos:u32) {
    let event=&mut *(timer as *mut (u8,i64,u32));
    assert_eq!(event.0,0,"duplicate reset");
    *event=(1,secs,nanos);
}
fn main() {
    assert_eq!(std::mem::offset_of!(TimerState, timer),32);
    assert_eq!(std::mem::offset_of!(TimerState, phase),41);
    assert_eq!(std::mem::offset_of!(Activity, pending_nanos),24);
    assert_eq!(std::mem::offset_of!(Activity, last_secs),48);
    assert_eq!(std::mem::offset_of!(Activity, last_nanos),56);
    std::panic::set_hook(Box::new(|_| {}));
    for line in io::stdin().lock().lines() {
        let line=line.unwrap();
        let x:Vec<&str>=line.split_whitespace().collect();
        assert_eq!(x.len(),8);
        let mut event=(0u8,0i64,0u32);
        let mut s=TimerState {phase:x[0].parse().unwrap(),allow_flag:x[2].parse().unwrap(),
            interval_secs:x[3].parse().unwrap(),interval_nanos:x[4].parse().unwrap(),
            timer:(&mut event as *mut (u8,i64,u32)).cast(),opaque:[0xa5;20]};
        let a=Activity {pending_nanos:x[5].parse().unwrap(),last_secs:x[6].parse().unwrap(),
            last_nanos:x[7].parse().unwrap(),opaque0:[0x5a;24],opaque1:[0x3c;20]};
        let before=(s.interval_secs,s.interval_nanos,s.allow_flag,s.timer,s.opaque);
        let r=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||unsafe {
            helper::rearm(&mut s,x[1].parse().unwrap(),&a)
        }));
        if let Err(e)=r {event.0=e.downcast_ref::<Failure>().expect("unexpected failure").0;}
        assert_eq!(before,(s.interval_secs,s.interval_nanos,s.allow_flag,s.timer,s.opaque));
        assert_eq!(a.opaque0,[0x5a;24]);assert_eq!(a.opaque1,[0x3c;20]);
        println!("{} {} {} {}",s.phase,event.0,event.1,event.2);
    }
}
