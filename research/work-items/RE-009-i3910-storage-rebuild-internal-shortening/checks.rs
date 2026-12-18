#[path="candidate.rs"] mod candidate;
use candidate::*;
use std::cell::RefCell;
struct Script {
    proposed: Vec<u8>, score: i32,
    events: RefCell<Vec<(u8, Vec<u8>, Vec<u8>)>>,
}
impl Comparator for Script {
    fn separator(&self, key: &mut Vec<u8>, limit: &[u8]) {
        self.events.borrow_mut().push((0,key.clone(),limit.to_vec()));
        *key = self.proposed.clone();
    }
    fn successor(&self, key: &mut Vec<u8>) {
        self.events.borrow_mut().push((1,key.clone(),vec![]));
        *key = self.proposed.clone();
    }
    fn compare(&self, a: &[u8], b: &[u8]) -> i32 {
        self.events.borrow_mut().push((2,a.to_vec(),b.to_vec()));
        self.score
    }
}
fn internal(user: &[u8], trailer: u64) -> Vec<u8> {
    let mut k=user.to_vec();k.extend_from_slice(&trailer.to_le_bytes());k
}
#[test]
fn acceptance_and_dispatch_matrix() {
    // Controlled comparator separates the adapter's acceptance contract from
    // the independent bytewise shortening policy. Negative values need not be -1.
    let lengths=[0,1,2,7,8,15,16,127,128,255,256,4096];
    let mut cases=0;
    for n in lengths {for m in lengths {for score in [i32::MIN,-255,-1,0,1,255,i32::MAX] {
      for separator in [false,true] {for trailer in [0,u64::MAX,0x123456789abcdef0] {
        let user=vec![0xa5;n];let proposed=vec![0x5a;m];
        let original=internal(&user,trailer);let mut k=original.clone();
        let limit=internal(b"\x00\xffboundary",!trailer);
        let c=Script{proposed:proposed.clone(),score,events:RefCell::new(vec![])};
        let got=if separator {internal_separator(&c,&mut k,&limit)} else {internal_successor(&c,&mut k)};
        let accepted=m<=n && score.is_negative();
        assert_eq!(got,Ok(accepted));
        let expected=if accepted {internal(&proposed,0xffffffffffffff16)} else {original};
        assert_eq!(k,expected);
        let mut events=vec![(if separator {0}else{1},user.clone(),if separator {b"\x00\xffboundary".to_vec()}else{vec![]})];
        if m<=n {events.push((2,user,proposed));}
        assert_eq!(*c.events.borrow(),events);
        cases+=1;
      }}
    }}}
    assert_eq!(cases,6048);
}
#[test]
fn malformed_inputs_are_atomic() {
    let c=Script{proposed:vec![9],score:-1,events:RefCell::new(vec![])};
    for n in 0..8 {
        let mut k=vec![0xff;n];let before=k.clone();
        assert_eq!(internal_successor(&c,&mut k),Err(ShortInternalKey));assert_eq!(k,before);
        assert_eq!(internal_separator(&c,&mut k,&internal(b"z",0)),Err(ShortInternalKey));assert_eq!(k,before);
        let mut valid=internal(b"a",0);let before=valid.clone();
        assert_eq!(internal_separator(&c,&mut valid,&vec![0;n]),Err(ShortInternalKey));assert_eq!(valid,before);
    }
    assert!(c.events.borrow().is_empty());
}
struct Bytewise;
impl Comparator for Bytewise {
    fn separator(&self,k:&mut Vec<u8>,l:&[u8]) {
        // Oracle enumerates incremented prefixes, rather than the native
        // mismatch/suffix branches. Only shortest qualifying prefix is used.
        let original=k.clone();
        for n in 1..=original.len() {
            if original[n-1]==255 {continue;}
            let mut p=original[..n].to_vec();p[n-1]+=1;
            if original.as_slice()<p.as_slice() && p.as_slice()<l {*k=p;return;}
        }
    }
    fn successor(&self,k:&mut Vec<u8>) {
        for i in 0..k.len() {if k[i]!=255 {k[i]+=1;k.truncate(i+1);return;}}
    }
    fn compare(&self,a:&[u8],b:&[u8])->i32 { match a.cmp(b) {std::cmp::Ordering::Less=>-1,std::cmp::Ordering::Equal=>0,std::cmp::Ordering::Greater=>1} }
}
#[test]
fn composed_lookup_boundaries() {
    let fixed:[(&[u8],&[u8],&[u8]);6]=[
      (b"abc",b"abd",b"abc"),(b"abc",b"abde",b"abd"),
      (b"a\xff\xff",b"b",b"a\xff\xff"),(b"a\xff\xfe",b"b",b"a\xff\xff"),
      (b"",b"z",b""),(b"same",b"same",b"same")];
    for (a,b,want) in fixed {
        let mut k=internal(a,0x0102030405060708);let old=k.clone();
        let changed=internal_separator(&Bytewise,&mut k,&internal(b,42)).unwrap();
        assert_eq!(changed,a!=want);
        assert_eq!(k,if changed {internal(want,0xffffffffffffff16)} else {old});
    }
    for n in [0,1,2,7,15,16,127,128,4096] {
        for pos in 0..n { for byte in [0,1,127,128,254] {
            let mut user=vec![255;n];user[pos]=byte;
            let mut want=user[..=pos].to_vec();want[pos]+=1;
            let mut k=internal(&user,0);
            assert_eq!(internal_successor(&Bytewise,&mut k),Ok(true));
            assert_eq!(k,internal(&want,0xffffffffffffff16));
        }}
        let mut k=internal(&vec![255;n],0);let old=k.clone();
        assert_eq!(internal_successor(&Bytewise,&mut k),Ok(false));assert_eq!(k,old);
    }
}
