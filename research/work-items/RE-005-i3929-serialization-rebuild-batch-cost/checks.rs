#[path="candidate.rs"] mod candidate;
use candidate::*;
use std::sync::Mutex;
static STATE: Mutex<(usize,usize,usize,usize,Vec<(usize,usize,usize)>)> = Mutex::new((0,0,0,0,Vec::new()));
#[no_mangle] extern "C" fn release_storage(p:usize,n:usize,f:usize) { STATE.lock().unwrap().4.push((p,n,f)); }
#[no_mangle] extern "C" fn observe_io(p:usize) { STATE.lock().unwrap().4.push((p,0,1)); }
fn fixture(counter: &mut usize) -> Outcome {
    assert_eq!(*counter,0,"counter must start at zero");
    let mut s=STATE.lock().unwrap();
    s.3+=1; *counter=s.1;
    match s.0 {
        0=>Err(Error::E0),1=>Err(Error::E1([17,19])),2=>Err(Error::E2([23,29])),
        3=>Err(Error::E3([s.2,0x12345678,37])),4=>Err(Error::E4),
        5=>Err(Error::E5([41,0xabcdef])),6=>Err(Error::E6([43,47])),
        7=>Err(Error::E7([0x11223344,53])),8=>Ok(()),_=>unreachable!()
    }
}
fn main() {
    assert_eq!(std::mem::size_of::<Outcome>(),32);
    let mut count=0;
    for tag in 0..=8 { for retained in [0,1,250,251,65535,65536,u32::MAX as usize,1usize<<32,usize::MAX] { for capacity in [0,1,16,usize::MAX] {
        *STATE.lock().unwrap()=(tag,retained,capacity,0,vec![]);
        assert_eq!(batch_cost(&Input{callback:fixture}),retained);
        let s=STATE.lock().unwrap(); assert_eq!(s.3,1);
        let expected=match tag {3 if capacity!=0=>vec![(0x12345678,capacity,0)],5=>vec![(0xabcdef,0,1)],7=>vec![(0x11223344,16,0)],_=>vec![]};
        assert_eq!(s.4,expected); count+=1;
    } } }
    println!("{count} wrapper boundary/cleanup fixtures passed");
}
