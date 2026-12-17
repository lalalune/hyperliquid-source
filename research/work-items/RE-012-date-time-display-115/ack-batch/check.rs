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
#[serde(rename = "BugAlertAck", expecting = "struct BugAlertAck")]
struct RefAck {
    code_location: String,
    last_seen_before: chrono::NaiveDateTime,
}

fn main() {
    let mut counts = [0; 3];
    let mut check = |s: &str, prefix: usize, valid: bool| {
        assert!(std::hint::black_box(cfg!(feature = "meter")));
        let before = LIVE.load(Relaxed);
        {
            let mut a = Deserializer::from_str(s);
            let mut b = Deserializer::from_str(s);
            let result = foundation_ack_batch(&mut a);
            assert_eq!(result.is_ok(), valid, "{s}");
            match (result, Vec::<RefAck>::deserialize(&mut b)) {
                (Ok(v), Ok(w)) => {
                    counts[0] += 1;
                    assert_eq!(v.len(), prefix);
                    assert_eq!(w.len(), prefix);
                    let cap = if prefix == 0 {
                        0
                    } else {
                        prefix.next_power_of_two().max(4)
                    };
                    assert_eq!(v.capacity(), cap);
                    for (i, (x, y)) in v.iter().zip(w).enumerate() {
                        assert_eq!(x.code_location, y.code_location);
                        assert_eq!(y.last_seen_before.to_string(), "2024-01-01 00:00:00");
                        assert_eq!(x.code_location, if i % 2 == 0 { "a\nb" } else { "" });
                        assert_eq!(&x.last_seen_before.0[4..], &[0; 8]);
                    }
                }
                (Err(x), Err(y)) => {
                    counts[if x.is_data() { 1 } else { 2 }] += 1;
                    assert_eq!(x.classify(), y.classify());
                    assert_eq!(x.to_string(), y.to_string(), "{s}");
                }
                _ => panic!("{s}"),
            }
            let offset = a.into_iter::<String>().byte_offset();
            assert_eq!(offset, b.into_iter::<String>().byte_offset());
            if valid {
                assert_eq!(offset, s.find(",tail").unwrap());
            }
        }
        assert_eq!(LIVE.load(Relaxed), before, "retained allocation for {s}");
    };
    let mut items = Vec::new();
    for n in 0..=65 {
        let mut start = format!("[{}", items.join(","));
        check(&format!("{start}],tail"), n, true);
        check(&start, n, false);
        if n > 0 {
            check(&format!("{start},]"), n, false);
            check(&format!("{start} null]"), n, false);
            start.push(',');
        }
        for bad in [
            "{}",
            "false",
            "[1]",
            r#"["allocated","bad"]"#,
            r#"{"code_location":"a","last_seen_before":null}"#,
            r#"["a","2024-1-1T0:0:0",3]"#,
        ] {
            for (i, _) in bad.char_indices() {
                check(&format!("{start}{}", &bad[..i]), n, false);
            }
            check(&format!("{start}{bad}]"), n, false);
        }
        items.push(if n % 2 == 0 {
            r#"["a\nb","2024-1-1T0:0:0"]"#
        } else {
            r#"{"last_seen_before":"2024-1-1T0:0:0","code_location":""}"#
        });
    }
    for s in ["null", "false", "{}", "123", "\"x\""] {
        check(s, 0, false);
    }
    println!(
        "batch [success,data,syntax or EOF] {counts:?}; live byte balance passed for every case"
    );
}
