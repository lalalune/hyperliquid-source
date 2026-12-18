#[path="candidate.rs"] mod candidate;
use candidate::*;
use std::io::{self, BufRead};
fn main() {
    assert_eq!(std::mem::size_of::<Tx>(),336);
    assert_eq!(std::mem::size_of::<Receipt>(),40);
    assert_eq!(std::mem::size_of::<Row>(),32);
    assert_eq!(std::mem::align_of::<Row>(),16);
    assert_eq!(std::mem::offset_of!(Row,reward),0);
    assert_eq!(std::mem::offset_of!(Row,gas),16);
    assert_eq!(std::mem::offset_of!(Input,tx),0);
    assert_eq!(std::mem::offset_of!(Input,receipts),16);
    assert_eq!(std::mem::offset_of!(Tx,zero),64);
    assert_eq!(std::mem::offset_of!(Tx,other),80);
    assert_eq!(std::mem::offset_of!(Tx,priority),96);
    assert_eq!(std::mem::offset_of!(Receipt,cumulative),24);
    assert_eq!(std::mem::offset_of!(Input,index),32);
    assert_eq!(std::mem::offset_of!(Input,end),40);
    assert_eq!(std::mem::offset_of!(Input,base),48);
    assert_eq!(std::mem::offset_of!(Input,previous),56);
    std::panic::set_hook(Box::new(|_| {}));
    for line in io::stdin().lock().lines() {
        let line=line.unwrap();
        let v:Vec<u128>=line.split_whitespace().map(|x|u128::from_str_radix(x,16).unwrap()).collect();
        let base=v[0] as u64; let previous=v[1] as u64;
        let index=v[2] as usize; let end=v[3] as usize;
        let mut tx=Vec::new(); let mut receipts=Vec::new();
        for r in v[4..].chunks_exact(5) {
            tx.push(Tx{prefix:r[0],zero:r[1],other:r[2],priority:r[3],unused:[0;48],tail:[0;224]});
            receipts.push(Receipt{unused:[0;3],cumulative:r[4] as u64,tail:0});
        }
        let result=std::panic::catch_unwind(|| unsafe { collect_rewards(Input{tx:tx.as_ptr(),tx_len:tx.len(),
            receipts:receipts.as_ptr(),receipt_len:receipts.len(),index,end,base:&base,previous}) });
        match result { Err(_)=>println!("panic"), Ok(rows)=> {
            print!("{}",rows.len()); for row in rows {print!(" {:x}:{:x}",row.reward,row.gas);} println!();
        }}
    }
}
