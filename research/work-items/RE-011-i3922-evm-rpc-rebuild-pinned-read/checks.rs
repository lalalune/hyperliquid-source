use evm_rpc::store::pinned_read::{read_encoded_key, ReadBackend, ReadOutcome};
use std::cell::RefCell;
#[derive(Default)]
struct State {
    null_options: bool,
    error: Option<Vec<u8>>,
    found: bool,
    events: Vec<&'static str>,
    key: Vec<u8>,
}
#[derive(Default)]
struct Backend(RefCell<State>);
impl ReadBackend for Backend {
    type Options = usize;
    type Pin = usize;
    type Error = Vec<u8>;
    fn create_options(&self) -> Option<usize> {
        let mut s = self.0.borrow_mut();
        s.events.push("create");
        if s.null_options {
            None
        } else {
            Some(1)
        }
    }
    fn destroy_options(&self, p: Option<usize>) {
        let mut s = self.0.borrow_mut();
        assert_eq!(p.is_none(), s.null_options);
        s.events.push("destroy_options");
    }
    fn get(&self, opts: usize, key: &[u8]) -> ReadOutcome<usize, Vec<u8>> {
        assert_eq!(opts, 1);
        let mut s = self.0.borrow_mut();
        s.events.push("get");
        s.key = key.to_vec();
        ReadOutcome {
            pin: if s.found { Some(0xbee) } else { None },
            error: s.error.clone(),
        }
    }
    fn error_bytes<'a>(&self, e: &'a Vec<u8>) -> &'a [u8] {
        e
    }
    fn free_error(&self, _e: Vec<u8>) {
        self.0.borrow_mut().events.push("free_error");
    }
    fn destroy_pin(&self, p: usize) {
        assert_eq!(p, 0xbee);
        self.0.borrow_mut().events.push("destroy_pin");
    }
}
impl Backend {
    fn new(null_options: bool, found: bool, error: Option<Vec<u8>>) -> Self {
        Self(RefCell::new(State {
            null_options,
            found,
            error,
            ..Default::default()
        }))
    }
    fn events(&self, e: &[&str]) {
        assert_eq!(self.0.borrow().events, e);
    }
}
#[test]
fn presence_absence_and_key_boundaries() {
    for n in [0, 1, 2, 52, 54, 255, 256, 4096] {
        for found in [false, true] {
            let b = Backend::new(false, found, None);
            let key: Vec<u8> = (0..n).map(|i| i as u8).collect();
            let result = read_encoded_key(&b, key.clone()).unwrap();
            assert_eq!(b.0.borrow().key, key);
            assert_eq!(result.is_some(), found);
            b.events(&["create", "get", "destroy_options"]);
            if let Some(pin) = result {
                assert_eq!(pin.token(), 0xbee);
                drop(pin);
                b.events(&["create", "get", "destroy_options", "destroy_pin"]);
            }
        }
    }
}
#[test]
fn null_options_skips_lookup_but_destroys_null() {
    let b = Backend::new(true, true, Some(b"unused".to_vec()));
    let error = read_encoded_key(&b, vec![0, 255]).err().unwrap();
    assert_eq!(error.len(), 152);
    assert_eq!(error, "Unable to create RocksDB read options. This is a fairly trivial call, and its failure may be indicative of a mis-compiled or mis-loaded RocksDB library.");
    b.events(&["create", "destroy_options"]);
}
#[test]
fn error_precedence_and_lossy_ownership() {
    for (bytes, expected) in [
        (vec![], ""),
        (b"read failed".to_vec(), "read failed"),
        (vec![0xff], "�"),
        (vec![0xe2, 0x82], "�"),
        (vec![0xc0, 0xaf], "��"),
        (b"a\xf0\x90\x80b".to_vec(), "a�b"),
        (b"first\0ignored".to_vec(), "first"),
    ] {
        for found in [false, true] {
            let b = Backend::new(false, found, Some(bytes.clone()));
            assert_eq!(read_encoded_key(&b, vec![]).err().unwrap(), expected);
            b.events(&["create", "get", "free_error", "destroy_options"]);
        }
    }
}
