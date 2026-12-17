#[path = "../../../../src/node115-date-time-display/src/ack_batch.rs"]
mod ack_batch;
#[path = "../../../../src/node115-date-time-display/src/bug_ack.rs"]
mod bug_ack;
#[allow(unused_attributes)]
#[path = "../../../../src/node115-date-time-display/src/token_stamp.rs"]
mod token_stamp;
use ack_batch::foundation_ack_batch;
use serde::Deserialize;
use serde_json::Deserializer;
#[cfg(feature = "meter")]
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

#[cfg(feature = "meter")]
struct Meter;
static LIVE: AtomicUsize = AtomicUsize::new(0);
#[cfg(feature = "meter")]
#[global_allocator]
static METER: Meter = Meter;

// SAFETY: all requests go to System unchanged. No allocations in counters.
// Default realloc is allocate/copy/free, so both endpoints are counted.
#[cfg(feature = "meter")]
unsafe impl GlobalAlloc for Meter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            LIVE.fetch_add(layout.size(), Relaxed);
        }
        ptr
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[derive(Deserialize)]
struct BugAlertAck {
    code_location: String,
    last_seen_before: chrono::NaiveDateTime,
}

#[path = "../../../../src/node115-date-time-display/src/ack_document.rs"]
mod ack_document;
use ack_document::foundation_ack_document;
use serde_json::de::StrRead;

fn main() {
    assert_eq!(std::mem::size_of::<StrRead>(), 48);
    let mut counts = [0; 3];
    for n in [0, 1, 4, 5, 9, 33] {
        let item = r#"["a\nb","2024-01-01T00:00:00"]"#;
        let array = format!("[{}]", vec![item; n].join(","));
        for c in (0..=127)
            .map(char::from)
            .chain(['\u{a0}', '\u{2003}', '🦀'])
        {
            let s = format!("{array} \r\n\t{c}");
            let before = LIVE.load(Relaxed);
            {
                let mut stream = Deserializer::from_str(&s);
                assert_eq!(foundation_ack_batch(&mut stream).unwrap().len(), n);
                let got = foundation_ack_document(StrRead::new(&s));
                let expected = serde_json::from_str::<Vec<BugAlertAck>>(&s);
                match c {
                    '\t' | '\n' | '\r' | ' ' => {
                        let records = got.unwrap();
                        assert_eq!(records.len(), n);
                        for (record, reference) in records.iter().zip(expected.unwrap()) {
                            assert_eq!(record.code_location, reference.code_location);
                            assert_eq!(
                                reference.last_seen_before.to_string(),
                                "2024-01-01 00:00:00"
                            );
                        }
                        counts[0] += 1;
                    }
                    _ => {
                        let error = got.unwrap_err();
                        assert!(error.is_syntax());
                        assert_eq!(error.to_string(), "trailing characters at line 2 column 2");
                        assert_eq!(error.to_string(), expected.err().unwrap().to_string());
                        counts[1] += 1;
                    }
                }
            }
            assert_eq!(before, LIVE.load(Relaxed));
        }
    }
    for s in ["[{}]x", "[null]false", "[[]]x", "[1]x", "[] []", "[", " "] {
        let before = LIVE.load(Relaxed);
        {
            let err = foundation_ack_document(StrRead::new(s)).unwrap_err();
            assert_eq!(
                err.to_string(),
                serde_json::from_str::<Vec<BugAlertAck>>(s)
                    .err()
                    .unwrap()
                    .to_string()
            );
            counts[2] += 1;
        }
        assert_eq!(before, LIVE.load(Relaxed));
    }
    println!("whitespace, trailing, other errors {counts:?}, balanced requested bytes");
}
