//! Array and u32 encoder leaves against rows interpreted from node #115.
//!
//! Rows come from research/work-items/RE-005-i3907-array-encoder-emulation/verify.py, which runs 13
//! encoder bodies in tools/x86_115.py: the u32, [u64; 4], [u8; 20] and [u8; 32] size encoders on a
//! counter held inline (`EncoderImpl<SizeWriter>`) or behind a pointer (`EncoderImpl<&mut SizeWriter>`),
//! the byte-order u64 size writer 0x29360e0 in both orders, and the [u8; 20] / [u8; 32] writers of both
//! code units on a Vec<u8>. Counting rows fix the counter after the call; vector rows fix bytes, length,
//! capacity and every allocation request, including rows where the n-th request is refused. This file
//! has one test, so the allocator sees only its requests.
//!
//! Termination differs on purpose and is checked as such: where #115 panics (overflow Location
//! enc/write.rs:78:9) or calls the allocation-error handler 0x141e264, bincode-fork returns an error.
//! The writer state left behind must still be the target's.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use bincode_fork::{
    Configuration, Encode, EncodeError, EncoderImpl, SizeWriter, VecWriter, Writer, standard,
};

const ROWS: &str =
    include_str!("../../../research/work-items/RE-005-i3907-array-encoder-emulation/vectors.tsv");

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

/// The array operand the target was given: bytes 0x10, 0x11, ...
fn pattern<const N: usize>() -> [u8; N] {
    std::array::from_fn(|i| 0x10 + i as u8)
}

fn array4(text: &str) -> [u64; 4] {
    let v: Vec<u64> = text.split(',').map(|x| x.parse().unwrap()).collect();
    v.try_into().unwrap()
}

fn encode_into<W: Writer>(f: &[&str], enc: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
    match f[0] {
        "u32_size_ref" => u32::try_from(f[1].parse::<u64>().unwrap())
            .unwrap()
            .encode(enc),
        "u64x4_size_ref" | "u64x4_size" | "u64x4_size_b" => array4(f[1]).encode(enc),
        "u8x20_size" => pattern::<20>().encode(enc),
        "u8x32_size" | "u8x32_size_b" | "u8x32_size_ref" => pattern::<32>().encode(enc),
        "u64_size_ord" => enc.write_u64(f[1].parse().unwrap()),
        other => panic!("unknown row kind {other}"),
    }
}

fn size_row(f: &[&str]) {
    let start: u64 = f[3].parse().unwrap();
    let config: Configuration = match f[2] {
        "-" | "0" => standard(),
        "1" => standard().with_big_endian(),
        other => panic!("unknown order {other}"),
    };
    let (got, after) = if f[0].ends_with("_ref") || f[0] == "u64_size_ord" {
        // The encoder holds a pointer to the counter (0x5822160, 0x58222e0, 0x5822460), or the
        // counter is passed directly (0x29360e0).
        let mut sw = SizeWriter::with_initial(start);
        let mut enc = EncoderImpl::new(&mut sw, config);
        let got = encode_into(f, &mut enc);
        (got, sw.bytes_written)
    } else {
        // The counter sits inside the encoder at +0x10.
        let mut enc = EncoderImpl::new(SizeWriter::with_initial(start), config);
        let got = encode_into(f, &mut enc);
        (got, enc.into_writer().bytes_written)
    };
    match f[6] {
        "ok" => assert!(got.is_ok(), "{f:?}"),
        // #115 panics with "attempt to add with overflow"; bincode-fork reports it.
        "overflow" => assert!(
            matches!(got, Err(EncodeError::Other("size overflow"))),
            "{f:?}"
        ),
        other => panic!("unexpected outcome {other}"),
    }
    assert_eq!(after.to_string(), f[8], "counter {f:?}");
}

fn vec_row(f: &[&str]) {
    let prefill: usize = f[3].parse().unwrap();
    let free: usize = f[4].parse().unwrap();
    let refuse: usize = f[5].parse().unwrap();
    let mut writer = VecWriter::with_capacity(prefill + free);
    let fill: Vec<u8> = (0..prefill).map(|i| 0xA0 + i as u8).collect();
    writer.write(&fill).unwrap();
    let mut enc = EncoderImpl::new(writer, standard());

    COUNT.store(0, Ordering::SeqCst);
    REFUSE.store(refuse, Ordering::SeqCst);
    RECORD.store(true, Ordering::SeqCst);
    let got = match f[0] {
        "u8x20_vec" | "u8x20_vec_b" => pattern::<20>().encode(&mut enc),
        "u8x32_vec" | "u8x32_vec_b" => pattern::<32>().encode(&mut enc),
        other => panic!("unknown row kind {other}"),
    };
    RECORD.store(false, Ordering::SeqCst);

    match f[6] {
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
    assert_eq!(
        if hex.is_empty() { "-" } else { &hex },
        f[10],
        "bytes {f:?}"
    );
    assert_eq!(out.len().to_string(), f[9], "length {f:?}");
    assert_eq!(out.capacity().to_string(), f[8], "capacity {f:?}");
    let joined = requests.join(",");
    assert_eq!(
        if joined.is_empty() { "-" } else { &joined },
        f[11],
        "allocations {f:?}"
    );
}

#[test]
fn array_and_u32_encoders_match_node115_counter_bytes_capacity_and_allocations() {
    let mut lines = ROWS.lines();
    assert_eq!(
        lines.next().unwrap(),
        "fn\tinput\torder\tstart\tfree\trefuse\toutcome\tlocation\tcount_or_cap\tlen\tbytes\trequests"
    );
    let mut seen = std::collections::BTreeMap::<(String, String), usize>::new();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 12, "{line}");
        if f[0].contains("_vec") {
            vec_row(&f);
        } else {
            size_row(&f);
        }
        *seen
            .entry((f[0].to_string(), f[6].to_string()))
            .or_default() += 1;
    }
    let counts: Vec<String> = seen
        .iter()
        .map(|((k, o), n)| format!("{k}:{o}={n}"))
        .collect();
    assert_eq!(
        counts.join(" "),
        "u32_size_ref:ok=50 u32_size_ref:overflow=22 u64_size_ord:ok=80 u64_size_ord:overflow=64 \
         u64x4_size:ok=101 u64x4_size:overflow=94 u64x4_size_b:ok=101 u64x4_size_b:overflow=94 \
         u64x4_size_ref:ok=101 u64x4_size_ref:overflow=94 u8x20_size:ok=4 u8x20_size:overflow=3 \
         u8x20_vec:ok=44 u8x20_vec:refused=40 u8x20_vec_b:ok=44 u8x20_vec_b:refused=40 \
         u8x32_size:ok=4 u8x32_size:overflow=3 u8x32_size_b:ok=4 u8x32_size_b:overflow=3 \
         u8x32_size_ref:ok=4 u8x32_size_ref:overflow=3 u8x32_vec:ok=68 u8x32_vec:refused=64 \
         u8x32_vec_b:ok=68 u8x32_vec_b:refused=64"
    );
}
