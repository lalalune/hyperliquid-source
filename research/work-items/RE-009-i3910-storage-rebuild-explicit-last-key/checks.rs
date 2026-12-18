#[path="candidate.rs"] mod candidate;
use candidate::*;
fn state() -> State { State { interval: 3, counter: 0, share: 1, delta: 0, bytes: vec![], restarts: vec![0], estimate: 8, annex_enabled: 0, increment: 1.0, annex: hash_index::HashIndexBuilder::new(1.0), stored_last_key: b"untouched".to_vec(), finished: 255 } }
#[test] fn matrix() {
    let mut count=0;
    for buffer in [0,1,2,7,128] { for interval in [-1,0,1,3,i32::MAX] { for counter in [-1,0,1,3,i32::MAX] { for share in [0,1,255] { for delta in [0,1,255] {
        let mut s=state();s.bytes=vec![99;buffer];s.interval=interval;s.counter=counter;s.share=share;s.delta=delta;
        let restart=counter>=interval;
        let common=if restart || share==0 {0} else {buffer.min(3)};
        let mut want=vec![99;buffer];want.extend([common as u8,(4-common) as u8]);
        if delta==0 {want.push(2)}
        want.extend_from_slice(&b"abcX"[common..]);
        want.extend_from_slice(if delta!=0 && common>0 {b"D"} else {b"AV"});
        add_with_last_key(&mut s,b"abcX",b"AV",b"abcY",b"D").unwrap();
        assert_eq!(s.bytes,want); assert_eq!(s.restarts,if restart {vec![0,buffer as u32]} else {vec![0]});
        assert_eq!(s.estimate,8+(want.len()-buffer) as u64+if restart {4} else {0});
        assert_eq!(s.counter,if restart {1} else {counter.wrapping_add(1)});
        assert_eq!(s.stored_last_key,b"untouched");assert_eq!(s.finished,255);count+=1;
    }}}}}
    assert_eq!(count,1125);
}
#[test] fn explicit_previous_and_boundaries() {
    for n in [0,1,127,128,16383,16384] {
        let mut s=state();s.bytes=vec![77;n];s.delta=255;
        let key=vec![42;n+1];let prior=vec![42;n+2];
        add_with_last_key(&mut s,&key,b"absolute",&prior,b"").unwrap();
        // Independent base-128 decoder checks shared/nonshared and absent length.
        let mut at=n;
        let decode=|at:&mut usize| {let mut v=0u32;let mut shift=0;loop {let b=s.bytes[*at];*at+=1;v|=((b&127) as u32)<<shift;if b<128 {break v}shift+=7;}};
        assert_eq!(decode(&mut at),n as u32);assert_eq!(decode(&mut at),1);
        assert_eq!(&s.bytes[at..],if n==0 {b"*absolute".as_slice()} else {b"*".as_slice()});
    }
    let mut s=state();s.bytes=vec![0;20];s.estimate=u64::MAX;
    add_with_last_key(&mut s,b"same",b"",b"same",b"").unwrap();
    assert_eq!(&s.bytes[20..],&[4,0,0]);assert_eq!(s.estimate,2);
}
#[test] fn annex_gate_and_restart_disable() {
    for enabled in [0,1,255] {for inc in [-1.0,-0.0,0.0,f64::NAN,f64::INFINITY,f64::MIN_POSITIVE,1.0] {
        let mut s=state();s.annex_enabled=enabled;s.increment=inc;
        let active=enabled!=0 && inc>0.0;
        let result=add_with_last_key(&mut s,b"short",b"v",b"",b"");
        assert_eq!(result,if active {Err(Error::ShortInternalKey)} else {Ok(())});
        if active {assert!(s.bytes.is_empty());assert_eq!(s.estimate,8);}
        let mut s=state();s.annex_enabled=enabled;s.increment=inc;
        add_with_last_key(&mut s,b"userKEY!12345678",b"v",b"",b"").unwrap();
        let mut annex=vec![];s.annex.append_to(&mut annex);
        assert_eq!(annex,if active {vec![0,1,0]} else {vec![255,1,0]});
    }}
    // Five one-byte user keys with identical eight-byte tags; the tag is excluded.
    let mut s=state();s.annex_enabled=1;s.interval=1;
    for user in b"abcde" {
        let mut key=vec![*user];key.extend_from_slice(b"12345678");
        add_with_last_key(&mut s,&key,b"v",b"",b"").unwrap();
    }
    let mut buckets=vec![];s.annex.append_to(&mut buckets);
    // Independent u32 hash fixtures: 5c8473b1,23291ba3,e9cdc3fa,b0726a16,7717124e.
    assert_eq!(buckets,vec![255,254,255,254,255,5,0]);
    for restarts in [0,1,254,255] {
        let mut s=state();s.annex_enabled=255;s.restarts=vec![0;restarts];
        add_with_last_key(&mut s,b"12345678",b"v",b"",b"").unwrap();
        assert_eq!(s.annex_enabled,if restarts==0 || restarts==255 {0} else {255});
    }
}
#[test] fn length_capacity_controls() {
    let max=0x3fff_ffff_ffff_ffff;
    assert!(append_fits(max,0));assert!(!append_fits(max,1));
    assert!(append_fits(max-128,128));assert!(!append_fits(max-128,129));
    // Native unsigned subtraction wraps even for corrupt over-limit lengths.
    assert!(append_fits(max+1,u64::MAX));
}
