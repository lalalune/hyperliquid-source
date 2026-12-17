// SPDX-License-Identifier: MIT
include!("helper.rs");
#[cfg(test)] mod tests {
    use super::*;
    use std::sync::Mutex;
    static PAIRS:Mutex<Vec<(usize,usize)>>=Mutex::new(Vec::new());
    static CALLS:Mutex<usize>=Mutex::new(0);
    #[unsafe(no_mangle)] extern "C-unwind" fn tree_next(state:*mut Cursor)->Pair {
        unsafe {if (*state).words[8]==98 {panic!("controlled external iterator unwind");}}
        *CALLS.lock().unwrap()+=1;
        let mut pairs=PAIRS.lock().unwrap();
        if pairs.is_empty(){return Pair{key:core::ptr::null(),payload:core::ptr::null()};}
        let (a,b)=pairs.remove(0);
        // Tests may request transition to the contiguous branch after one call.
        unsafe {if (*state).words[8]==99 {(*state).words[0]=2;}}
        Pair{key:a as *const u64,payload:b as *const u8}
    }
    fn item(key:u64,kind:u32,quantity:u64)->Item {
        let mut bytes=[0x5a;60];bytes[12..20].copy_from_slice(&quantity.to_le_bytes());Item{key,kind,bytes}
    }
    fn cursor(a:&[Item],b:&[Item])->Cursor {
        Cursor{words:[2,a.as_ptr() as usize,a.as_ptr() as usize+a.len()*72,b.as_ptr() as usize,b.as_ptr() as usize+b.len()*72,11,12,13,14]}
    }
    unsafe fn get(c:&mut Cursor)->Item {
        let mut out=item(u64::MAX,77,u64::MAX);
        let p=&mut out as *mut Item;
        assert_eq!(unsafe{filtered_next(p,c,core::ptr::null_mut())},p);out
    }
    #[test] fn layout(){assert_eq!(core::mem::size_of::<Item>(),72);assert_eq!(core::mem::offset_of!(Item,kind),8);assert_eq!(core::mem::size_of::<Cursor>(),72);}
    #[test] fn exhaustion_only_writes_tag(){let a=[];let mut c=cursor(&a,&a);let out=unsafe{get(&mut c)};assert_eq!(out.kind,2);assert_eq!(out.key,u64::MAX);assert_eq!(out.bytes,item(0,0,u64::MAX).bytes);}
    #[test] fn exhaustive_two_run_sequences(){
        // 4^5 alternatives, every split, quantity/tag filters independently vary.
        for encoded in 0..1024usize {let mut x=encoded;let mut rows=Vec::new();for i in 0..5 {let code=x%4;x/=4;rows.push(item(i,if code&1==0{1}else{2},if code&2==0{0}else{7}));}
            let expected:Vec<_>=rows.iter().filter(|r|r.kind!=2 && u64::from_le_bytes(r.bytes[12..20].try_into().unwrap())!=0).map(|r|r.key).collect();
            for split in 0..=5 {let mut c=cursor(&rows[..split],&rows[split..]);let mut got=Vec::new();loop{let r=unsafe{get(&mut c)};if r.kind==2{break;}got.push(r.key);assert_eq!(r.bytes,rows[r.key as usize].bytes);}
                assert_eq!(got,expected);assert_eq!(&c.words[5..],&[11,12,13,14]);assert_eq!(c.words[1],c.words[2]);assert_eq!(c.words[3],c.words[4]);}
        }
    }
    #[test] fn run_swap_and_advance(){let a=[item(1,0,9)];let b=[item(2,1,8)];let mut c=cursor(&a,&b);assert_eq!(unsafe{get(&mut c)}.key,1);assert_eq!(c.words[1],c.words[2]);assert_eq!(unsafe{get(&mut c)}.key,2);assert_eq!(c.words[3],a.as_ptr() as usize+72);assert_eq!(c.words[4],c.words[3]);}
    #[test] fn discontiguous_tree_pair(){*CALLS.lock().unwrap()=0;let key=123u64;let payload=item(999,1,99);*PAIRS.lock().unwrap()=vec![(&key as *const _ as usize,&payload.kind as *const _ as usize)];let mut c=Cursor{words:[0;9]};let r=unsafe{get(&mut c)};assert_eq!(r.key,123);assert_eq!(r.bytes,payload.bytes);assert_eq!(*CALLS.lock().unwrap(),1);}
    #[test] fn tree_to_run_transition(){*CALLS.lock().unwrap()=0;let a=[item(9,1,2)];let b=[];let skip=item(1,1,0);*PAIRS.lock().unwrap()=vec![(&skip.key as *const _ as usize,&skip.kind as *const _ as usize)];let mut c=cursor(&a,&b);c.words[0]=1;c.words[8]=99;assert_eq!(unsafe{get(&mut c)}.key,9);assert_eq!(*CALLS.lock().unwrap(),1);}
    #[test] fn delegated_exhaustion(){PAIRS.lock().unwrap().clear();let mut c=Cursor{words:[0;9]};assert_eq!(unsafe{get(&mut c)}.kind,2);}
    #[test] fn delegated_unwind_propagates(){
        let mut c=Cursor{words:[0;9]};c.words[8]=98;
        let before=c.words;let mut out=item(42,1,7);let saved=out;
        let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||unsafe{filtered_next(&mut out,&mut c,core::ptr::null_mut())}));
        assert!(result.is_err());assert_eq!(c.words,before);assert_eq!(out.key,saved.key);assert_eq!(out.kind,saved.kind);assert_eq!(out.bytes,saved.bytes);
    }
    #[test] fn quantity_boundaries(){for q in [1,u64::MAX,1<<63]{let a=[item(3,0,q)];let mut c=cursor(&a,&[]);let r=unsafe{get(&mut c)};assert_eq!(r.key,3);assert_eq!(r.bytes,a[0].bytes);}}
}
