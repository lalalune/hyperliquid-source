#![forbid(unsafe_code)]

// Exercise the public constructors while retaining the release build's
// address-taken callbacks. No private representation or ABI annotations.
use bytes::{Bytes, BytesMut};
use std::sync::Arc;

pub struct View(pub Box<[u8]>);
impl AsRef<[u8]> for View {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

pub fn boxed(value: View) -> Bytes {
    Bytes::from_owner(value)
}
pub fn shared(value: Arc<[u8]>) -> Bytes {
    Bytes::from_owner(value)
}
pub fn array(value: [u8; 40]) -> Bytes {
    Bytes::from_owner(value)
}
pub fn words(value: Vec<u8>) -> Bytes {
    Bytes::from_owner(value)
}
pub fn ordinary(value: Vec<u8>) -> Bytes {
    Bytes::from(value)
}
pub fn fixed(value: &'static [u8]) -> Bytes {
    Bytes::from_static(value)
}
pub fn mutable(value: BytesMut) -> Bytes {
    value.freeze()
}
pub fn copy_slice(value: &Bytes) -> Bytes {
    value.clone()
}
pub fn release(value: Bytes) {
    drop(value)
}

#[test]
fn clone_retains_owner_and_slice_length() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Counted(Vec<u8>, Arc<AtomicUsize>);
    impl AsRef<[u8]> for Counted {
        fn as_ref(&self) -> &[u8] {
            &self.0
        }
    }
    impl Drop for Counted {
        fn drop(&mut self) {
            self.1.fetch_add(1, Ordering::SeqCst);
        }
    }

    let drops = Arc::new(AtomicUsize::new(0));
    let all = Bytes::from_owner(Counted(vec![1, 2, 3, 4], Arc::clone(&drops)));
    assert!(!all.is_unique());
    let head = all.slice(..1);
    let tail = all.slice(..3);
    assert_eq!(head.as_ptr(), tail.as_ptr());
    let one = copy_slice(&head);
    let three = copy_slice(&tail);
    assert_eq!(&one[..], &[1]);
    assert_eq!(&three[..], &[1, 2, 3]);
    for bytes in [head, tail, all, three] {
        release(bytes);
        assert_eq!(drops.load(Ordering::SeqCst), 0);
    }
    assert!(!one.is_unique());
    release(one);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
}
