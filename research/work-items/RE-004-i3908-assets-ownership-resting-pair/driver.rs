// Synthetic dependency-contract tests only; no captured code is linked. MIT.
#[path="pair.rs"] mod pair;
use pair::{Entry,Rows};
use std::io::{Read,Write};
use std::sync::atomic::{AtomicU64,Ordering::SeqCst};
static PROBE:AtomicU64=AtomicU64::new(0);
static TRACE:AtomicU64=AtomicU64::new(0);
static ASSET:AtomicU64=AtomicU64::new(0);
#[unsafe(no_mangle)]
fn user_rows(owner:*const u8,user:*const [u8;20])->*const Rows {
    assert_eq!(unsafe { *user },[0x25;20]);
    TRACE.fetch_or(1,SeqCst); owner.cast()
}
#[unsafe(no_mangle)]
fn asset_hash(a:u64,b:u64,key:u64)->u64 {
    assert_eq!((a,b,key),(0x115,0x3908,ASSET.load(SeqCst)));
    TRACE.fetch_or(2,SeqCst);a^b^key
}
#[unsafe(no_mangle)]
fn asset_probe(rows:*const Rows,hash:u64,key:&u64)->Option<usize> {
    assert!(!rows.is_null());assert_eq!(*key,ASSET.load(SeqCst));
    assert_eq!(hash,0x115^0x3908^key);TRACE.fetch_or(4,SeqCst);
    let p=PROBE.load(SeqCst);if p==u64::MAX {None} else {Some(p as usize)}
}
fn main(){
    assert_eq!(std::mem::size_of::<Entry>(),72);
    assert_eq!(std::mem::offset_of!(Entry,key),64);
    assert_eq!(std::mem::offset_of!(Rows,seed0),56);
    std::panic::set_hook(Box::new(|_|{}));
    let mut input=Vec::new();std::io::stdin().read_to_end(&mut input).unwrap();
    assert_eq!(input.len()%72,0);let mut output=Vec::new();
    for bytes in input.chunks_exact(72){
        let v:Vec<u64>=bytes.chunks_exact(8).map(|x|u64::from_le_bytes(x.try_into().unwrap())).collect();
        let [kind,asset,key,side,index,a,b,c,d]:[u64;9]=v.try_into().unwrap();
        assert!(kind<=4 && side<2);
        let entries:Vec<Entry>=(0..3).map(|i|Entry{opaque:0xdead,first:[a.wrapping_add(i*17),b.wrapping_add(i*17)],second:[c.wrapping_add(i*17),d.wrapping_add(i*17)],rest:[9,8,7],key:key.wrapping_add(i)}).collect();
        let rows=Rows{capacity:3,entries:if kind==4{std::ptr::null()}else{entries.as_ptr()},len:match kind{0|1=>0,2=>1,_=>3},opaque:[0;4],seed0:0x115,seed1:0x3908};
        let owner=if kind==0{std::ptr::null()}else{(&rows as *const Rows).cast()};
        PROBE.store(index,SeqCst);ASSET.store(asset,SeqCst);TRACE.store(0,SeqCst);
        let result=std::panic::catch_unwind(||unsafe{pair::resting_pair(owner,&[0x25;20],asset,side as u8)});
        let (x,y,panicked)=match result{Ok((x,y))=>(x,y,0),Err(_)=>(0,0,1)};
        for word in [x,y,TRACE.load(SeqCst),panicked]{output.extend_from_slice(&word.to_le_bytes());}
    }
    std::io::stdout().write_all(&output).unwrap();
}
