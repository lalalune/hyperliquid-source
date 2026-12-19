//! Scalar varint encoders against rows interpreted from node #115.
//!
//! Rows come from research/work-items/RE-005-i3907-scalar-encoder-emulation/verify.py, which runs
//! 0x5822850 (u64), 0x5822b90 (usize) and 0x58220e0 (u32) on the size-counting writer, and 0x5822910
//! with 0x5963a10 and 0x5963650 on a Vec<u8>, in tools/x86_115.py. Counting rows fix the counter after
//! the call; byte-vector rows fix bytes, length, capacity and every allocation request, including rows
//! where the n-th request is refused. This file has one test, so the allocator sees only its requests.
//!
//! Termination differs on purpose and is checked as such: where #115 panics (overflow Location
//! enc/write.rs:78:9) or calls the allocation-error handler 0x141e264, bincode-fork returns an error.
//! The writer state left behind must still be the target's.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use bincode_fork::{Encode, EncodeError, EncoderImpl, SizeWriter, VecWriter, Writer, standard};

const ROWS: &str =
    include_str!("../../../research/work-items/RE-005-i3907-scalar-encoder-emulation/vectors.tsv");

struct Counting;

static RECORD: AtomicBool = AtomicBool::new(false);
static REFUSE: AtomicUsize = AtomicUsize::new(0);
static COUNT: AtomicUsize = AtomicUsize::new(0);
static SIZES: [AtomicUsize; 16] = [const { AtomicUsize::new(0) }; 16];

/// Record a request; true when this request is the one to refuse.
fn note(size: usize) -> bool {
    if !RECORD.load(Ordering::SeqCst) {
        return false;
    }
    let at = COUNT.fetch_add(1, Ordering::SeqCst);
    SIZES[at].store(size, Ordering::SeqCst);
    at + 1 == REFUSE.load(Ordering::SeqCst)
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if note(layout.size()) {
            return std::ptr::null_mut();
        }
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if note(new_size) {
            return std::ptr::null_mut();
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn size_row(f: &[&str]) {
    let value: u64 = f[1].parse().unwrap();
    let start: u64 = f[2].parse().unwrap();
    let mut sw = SizeWriter::with_initial(start);
    let mut enc = EncoderImpl::new(&mut sw, standard());
    let got = match f[0] {
        "size_u64" => enc.write_u64(value),
        "size_usize" => enc.write_usize(value as usize),
        "size_u32" => u32::try_from(value).unwrap().encode(&mut enc),
        other => panic!("unknown row kind {other}"),
    };
    match f[5] {
        "ok" => assert!(got.is_ok(), "{f:?}"),
        // #115 panics with "attempt to add with overflow"; bincode-fork reports it.
        "overflow" => assert!(
            matches!(got, Err(EncodeError::Other("size overflow"))),
            "{f:?}"
        ),
        other => panic!("unexpected outcome {other}"),
    }
    assert_eq!(sw.bytes_written.to_string(), f[6], "counter {f:?}");
}

fn vec_row(f: &[&str]) {
    let value: u64 = f[1].parse().unwrap();
    let prefill: usize = f[2].parse().unwrap();
    let free: usize = f[3].parse().unwrap();
    let refuse: usize = f[4].parse().unwrap();
    let mut writer = VecWriter::with_capacity(prefill + free);
    let fill: Vec<u8> = (0..prefill).map(|i| 0xA0 + i as u8).collect();
    writer.write(&fill).unwrap();
    let mut enc = EncoderImpl::new(writer, standard());

    COUNT.store(0, Ordering::SeqCst);
    REFUSE.store(refuse, Ordering::SeqCst);
    RECORD.store(true, Ordering::SeqCst);
    let got = enc.write_u64(value);
    RECORD.store(false, Ordering::SeqCst);

    match f[5] {
        "ok" => assert!(got.is_ok(), "{f:?}"),
        // #115 reaches 0x141e264(1, size) and does not return; bincode-fork reports it.
        "refused" => assert!(
            matches!(got, Err(EncodeError::Other("allocation failed"))),
            "{f:?}"
        ),
        other => panic!("unexpected outcome {other}"),
    }
    let requests: Vec<String> = (0..COUNT.load(Ordering::SeqCst))
        .map(|i| SIZES[i].load(Ordering::SeqCst).to_string())
        .collect();
    let out = enc.into_writer().into_inner();
    let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(if hex.is_empty() { "-" } else { &hex }, f[8], "bytes {f:?}");
    assert_eq!(out.len().to_string(), f[7], "length {f:?}");
    assert_eq!(out.capacity().to_string(), f[6], "capacity {f:?}");
    let joined = requests.join(",");
    assert_eq!(
        if joined.is_empty() { "-" } else { &joined },
        f[9],
        "allocations {f:?}"
    );
}

#[test]
fn scalar_varint_encoders_match_node115_counter_bytes_capacity_and_allocations() {
    let mut lines = ROWS.lines();
    assert_eq!(
        lines.next().unwrap(),
        "fn\tvalue\tstart\tfree\trefuse\toutcome\tcount_or_cap\tlen\tbytes\trequests"
    );
    let mut seen = std::collections::BTreeMap::<(String, String), usize>::new();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 10, "{line}");
        if f[0] == "vec_u64" {
            vec_row(&f);
        } else {
            size_row(&f);
        }
        *seen
            .entry((f[0].to_string(), f[5].to_string()))
            .or_default() += 1;
    }
    let counts: Vec<String> = seen
        .iter()
        .map(|((k, o), n)| format!("{k}:{o}={n}"))
        .collect();
    assert_eq!(
        counts.join(" "),
        "size_u32:ok=66 size_u32:overflow=22 size_u64:ok=78 size_u64:overflow=43 \
         size_usize:ok=78 size_usize:overflow=43 vec_u64:ok=242 vec_u64:refused=104"
    );
}
