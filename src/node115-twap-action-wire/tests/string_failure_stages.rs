#[path = "../string_failure_stages.rs"]
mod string_failure_stages;
use string_failure_stages::{StringResult, StringSink, write_string};
struct Buffer<'a> {
    bytes: Vec<u8>,
    cap: u64,
    source: &'a [u8],
    fail: usize,
    grows: usize,
}
impl StringSink for Buffer<'_> {
    fn len(&self) -> u64 {
        self.bytes.len() as u64
    }
    fn capacity(&self) -> u64 {
        self.cap
    }
    fn try_grow(&mut self, c: u64) -> bool {
        self.grows += 1;
        if self.grows == self.fail {
            return false;
        }
        self.cap = c;
        true
    }
    fn header(&mut self, b: &[u8]) {
        self.bytes.extend_from_slice(b)
    }
    fn body(&mut self, n: u64) {
        assert_eq!(n, self.source.len() as u64);
        self.bytes.extend_from_slice(self.source)
    }
}
#[test]
fn actual_bytes_and_existing_prefix() {
    for (n, header) in [
        (0, vec![0xa0]),
        (31, vec![0xbf]),
        (32, vec![0xd9, 32]),
        (255, vec![0xd9, 255]),
        (256, vec![0xda, 1, 0]),
        (65535, vec![0xda, 255, 255]),
        (65536, vec![0xdb, 0, 1, 0, 0]),
    ] {
        let source: Vec<u8> = (0..n).map(|x| (x % 251) as u8).collect();
        for spare in 0..=6 {
            let mut b = Buffer {
                bytes: vec![0x73, 0x16],
                cap: 2 + spare,
                source: &source,
                fail: 0,
                grows: 0,
            };
            assert_eq!(write_string(&mut b, n as u64), StringResult(2, 0));
            let mut wanted = vec![0x73, 0x16];
            wanted.extend_from_slice(&header);
            wanted.extend_from_slice(&source);
            assert_eq!(b.bytes, wanted);
        }
    }
}
#[test]
fn failure_preserves_exact_completed_stage() {
    let source = [0x5a; 256];
    for (cap, fail, tag, prefix) in [
        (0, 1, 0, vec![]),
        (1, 1, 1, vec![0xda]),
        (3, 1, 1, vec![0xda, 1, 0]),
        (0, 2, 1, vec![0xda, 1, 0]),
    ] {
        let mut b = Buffer {
            bytes: Vec::new(),
            cap,
            source: &source,
            fail,
            grows: 0,
        };
        assert_eq!(write_string(&mut b, 256), StringResult(tag, 0x2600000003));
        assert_eq!(b.bytes, prefix);
    }
}
#[test]
#[should_panic]
fn corrupt_vector_length_rejected() {
    let mut b = Buffer {
        bytes: vec![1],
        cap: 0,
        source: &[],
        fail: 0,
        grows: 0,
    };
    write_string(&mut b, 0);
}
