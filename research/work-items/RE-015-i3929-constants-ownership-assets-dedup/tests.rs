// MIT. Only this independently compiled reconstruction runs, never the node.
#[path="helper.rs"] mod helper;
use helper::{Record, Payload, retain_last_in_run};
use std::sync::Mutex;
static FREED: Mutex<Vec<(usize, usize, usize)>> = Mutex::new(Vec::new());
#[no_mangle]
pub extern "C" fn release_payload(pointer: *mut u8, size: usize, flags: usize) {
    FREED.lock().unwrap().push((pointer as usize, size, flags));
}
fn case(keys: Vec<[u8;20]>, salt: usize) {
    FREED.lock().unwrap().clear();
    let caps: Vec<_> = (0..keys.len()).map(|i| (i+salt)%5).collect();
    let mut rows: Vec<_> = keys.iter().enumerate().map(|(i,k)| Record {
        key:*k, payload:Payload {capacity:caps[i], pointer:(i+1) as *mut u8, length:(i+salt)%7}
    }).collect();
    let pointer=rows.as_ptr(); let capacity=rows.capacity();
    // Independent oracle selects run END indices, rather than simulating swaps.
    let keep:Vec<_>=(0..keys.len()).filter(|&i| i+1==keys.len() || keys[i]!=keys[i+1]).collect();
    retain_last_in_run(&mut rows);
    assert_eq!(rows.as_ptr(),pointer); assert_eq!(rows.capacity(),capacity);
    assert_eq!(rows.len(),keep.len());
    for (r,&i) in rows.iter().zip(&keep) {
        assert_eq!(r.key,keys[i]); assert_eq!(r.payload.pointer as usize,i+1);
        assert_eq!(r.payload.capacity,caps[i]); assert_eq!(r.payload.length,(i+salt)%7);
    }
    let expected:Vec<_>=(0..keys.len()).filter(|i| !keep.contains(i) && caps[*i]!=0)
        .map(|i|(i+1,caps[i]*72,0)).collect();
    assert_eq!(*FREED.lock().unwrap(),expected);
    drop(rows);
    let mut all=FREED.lock().unwrap().clone();all.sort();
    let expected:Vec<_>=(0..keys.len()).filter(|&i| caps[i]!=0).map(|i|(i+1,caps[i]*72,0)).collect();
    assert_eq!(all,expected);
}
#[test]
fn exhaustive_runs_and_key_boundaries() {
    assert_eq!(std::mem::size_of::<helper::Header>(),24);
    assert_eq!(std::mem::offset_of!(helper::Header,pointer),8);
    assert_eq!(std::mem::offset_of!(helper::Header,length),16);
    assert_eq!(std::mem::size_of::<Record>(),48);
    assert_eq!(std::mem::offset_of!(Record,payload),24);
    assert_eq!(std::mem::size_of::<Payload>(),24);
    let mut count=0;
    for n in 0..=7 {
        for mut x in 0..3usize.pow(n) {
            let keys=(0..n).map(|_| {let mut k=[0;20];k[0]=(x%3) as u8;x/=3;k}).collect();
            case(keys,count);count+=1;
        }
    }
    // Every byte and bit, including the last four-byte SIMD lane, must matter.
    for byte in 0..20 {for bit in 0..8 {
        let a=[0;20];let mut b=a;b[byte]=1<<bit;
        case(vec![a,a,b,b,a],count);count+=1;
    }}
    for n in [0,1,2,19,20,21,63,64,65,127,256] {
        for run in [1,2,3,17,1000] {
            case((0..n).map(|i| {let mut k=[0;20];k[19]=((i/run)%3) as u8;k}).collect(),count);
            count+=1;
        }
    }
    println!("{count} cases: retained run-end payloads, release order/size/flags, zero capacity and unchanged allocation");
}
