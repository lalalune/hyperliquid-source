use std::{cell::RefCell, rc::Rc};
use evm_rpc::storage_key_read::{read_storage_key, StorageKeyReadError};
struct Value { bytes: Vec<u8>, trace: Rc<RefCell<Vec<&'static str>>> }
impl AsRef<[u8]> for Value { fn as_ref(&self)->&[u8] { self.trace.borrow_mut().push("borrow"); &self.bytes } }
impl Drop for Value { fn drop(&mut self) { self.trace.borrow_mut().push("drop"); } }
#[test]
fn present_success_error_and_unwind_release_after_decode() {
    for outcome in 0..3 {
        let trace=Rc::new(RefCell::new(vec![]));
        let t=trace.clone();
        let run=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            read_storage_key(b"Es", &[7;20], [1,2,3,4],
                |key| { assert_eq!(key.len(),54); t.borrow_mut().push("read"); Ok::<_,u8>(Some(Value{bytes:vec![],trace:t.clone()})) },
                |bytes| { assert!(bytes.is_empty()); t.borrow_mut().push("decode"); match outcome {0=>Ok([0,u64::MAX,2,3]),1=>Err(17u8),_=>panic!("authored decoder unwind")} })
        }));
        match outcome {0=>assert_eq!(run.unwrap(),Ok(Some([0,u64::MAX,2,3]))),1=>assert_eq!(run.unwrap(),Err(StorageKeyReadError::Decode(17))),_=>assert!(run.is_err())}
        assert_eq!(*trace.borrow(),["read","borrow","decode","drop"]);
    }
}
#[test]
fn absence_and_backend_error_do_not_decode() {
    for result in [Ok(None::<Vec<u8>>),Err(9u8)] {
        let expected=if result.is_ok(){Ok(None)}else{Err(StorageKeyReadError::Backend(9))};
        let got=read_storage_key(&[], &[0;20], [0;4], |_|result, |_|->Result<[u64;4],u8>{panic!("must not decode")});
        assert_eq!(got,expected);
    }
}
fn hex(s:&str)->Vec<u8>{(0..s.len()).step_by(2).map(|i|u8::from_str_radix(&s[i..i+2],16).unwrap()).collect()}
#[test]
fn target_key_fixtures_and_dynamic_prefix_boundaries() {
    let fixtures=include_str!("../RE-011-storage-read-115/key-vectors.tsv");
    let mut count=0;
    for line in fixtures.lines().skip(1) {
        let f:Vec<_>=line.split('\t').collect();
        let address:[u8;20]=hex(f[1]).try_into().unwrap();
        let slot:Vec<_>=f[2].split(',').map(|s|u64::from_str_radix(s,16).unwrap()).collect();
        let slot:[u64;4]=slot.try_into().unwrap();
        for n in [0,1,2,52,255,256,4096] {
            let prefix:Vec<_>=(0..n).map(|i|i as u8).collect();
            let got=read_storage_key(&prefix,&address,slot,|key| {
                assert_eq!(&key[..n],prefix); assert_eq!(&key[n..],hex(f[3]));
                Ok::<_,u8>(Some(vec![0,255,0]))
            },|bytes| {assert_eq!(bytes,[0,255,0]);Ok::<_,u8>(slot)});
            assert_eq!(got,Ok(Some(slot)));
        }
        count+=1;
    }
    assert_eq!(count,258);
}
