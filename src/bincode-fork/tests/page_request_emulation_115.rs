//! The key-value rows, gossip request, keyed number, optional reply and byte decoders of #115 and their encoders, run
//! end to end, against the crate's codec.
//!
//! Rows come from research/work-items/RE-005-i3907-page-request-codec-emulation/verify.py. Each fixes the result or
//! error, the bytes used, the stored budget and the bytes that the target's encoder gives for the decoded value.
//! `rows` also compares every allocator call, because `(Box<[u8]>, Box<[u8]>)` owns the same buffers as the target's
//! row. `room` rows start the byte counter so that only that many bytes fit; the target panics where `SizeWriter`
//! returns an error. `grow` rows write into a vector of that capacity and compare the growth calls. The `page` rows
//! are compared in src/net-utils/tests/evm_kvs_page_emulation_115.rs.

use bincode_fork::block_rows::BlobRow;
use bincode_fork::de::{BlockParentWire, GossipRpcRequest, decode_reply};
use bincode_fork::error::AllowedEnumVariants;
use bincode_fork::{
    Decode, DecodeError, DecoderImpl, Encode, EncodeError, EncoderImpl, SizeWriter, SliceReader, VecWriter, decode_from_slice,
    encode_to_vec, standard,
};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

/// Records allocator calls on this thread while `ON` is set, in the notation of the rows.
struct Recording;

thread_local! {
    static ON: Cell<bool> = const { Cell::new(false) };
    static EVENTS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

fn record(event: impl FnOnce() -> String) {
    let _ = ON.try_with(|on| {
        if on.replace(false) {
            EVENTS.with(|e| e.borrow_mut().push(event()));
            on.set(true);
        }
    });
}

unsafe impl GlobalAlloc for Recording {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(|| format!("m{}", layout.size()));
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(|| format!("z{}", layout.size()));
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        record(|| format!("f{}", layout.size()));
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record(|| format!("r{}->{new_size}", layout.size()));
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: Recording = Recording;

/// Run `f` and return its result with the allocator calls it made, equal neighbours counted.
fn recorded<T>(f: impl FnOnce() -> T) -> (T, String) {
    ON.set(true);
    let value = f();
    ON.set(false);
    let mut runs: Vec<(String, usize)> = Vec::new();
    for event in EVENTS.take() {
        match runs.last_mut() {
            Some((last, n)) if *last == event => *n += 1,
            _ => runs.push((event, 1)),
        }
    }
    let words: Vec<String> = runs.into_iter().map(|(e, n)| if n == 1 { e } else { format!("{n}*{e}") }).collect();
    (value, if words.is_empty() { "-".into() } else { words.join(" ") })
}

const ROWS: &str = include_str!("../../../research/work-items/RE-005-i3907-page-request-codec-emulation/vectors.tsv");

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// An input column: hex bytes, `-` for none, or `^N` for the first N bytes of the last input written in full.
fn input_of(s: &str, last: &mut Vec<u8>) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    if let Some(n) = s.strip_prefix('^') {
        return last[..n.parse().unwrap()].to_vec();
    }
    *last = hex(s);
    last.clone()
}

fn error(e: &DecodeError) -> String {
    match e {
        DecodeError::UnexpectedEnd { additional } => format!("UnexpectedEnd({additional})"),
        DecodeError::LimitExceeded => "LimitExceeded".into(),
        DecodeError::InvalidBytesLength => "InvalidBytesLength".into(),
        DecodeError::InvalidIntegerType { expected, found } => {
            format!("InvalidIntegerType({},{})", *expected as u8, *found as u8)
        }
        DecodeError::UnexpectedVariant { type_name, found, allowed: AllowedEnumVariants::Range { min, max } } => {
            format!("UnexpectedVariant({type_name},{found},{min}..{max})")
        }
        other => panic!("unexpected error {other:?}"),
    }
}

/// What one row says: state, output, bytes used, stored budget, encoded bytes, allocator calls.
type Line = [String; 6];

type Rows = Vec<(Box<[u8]>, Box<[u8]>)>;

/// The rows behind the variant number of a page.
struct Batch<'a>(&'a Rows);

impl Encode for Batch<'_> {
    fn encode<W: bincode_fork::Writer>(&self, e: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        e.write_u32(0)?;
        self.0.encode(e)
    }
}

fn text(bytes: &[u8], input: &[u8]) -> String {
    if bytes == input {
        "=".into()
    } else if bytes.is_empty() {
        ".".into()
    } else {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Decode with `read`, then describe the value and encode it with `write`.
fn run<'a, T>(
    input: &'a [u8],
    limit: Option<usize>,
    read: impl FnOnce(&mut DecoderImpl<SliceReader<'a>>) -> Result<T, DecodeError>,
    show: impl FnOnce(&T) -> String,
    write: impl FnOnce(&mut T) -> Option<Vec<u8>>,
) -> Line {
    let config = limit.map_or(standard(), |n| standard().with_limit_bytes(n as u64));
    let mut d = DecoderImpl::new(SliceReader::new(input), config);
    let (result, calls) = recorded(|| read(&mut d));
    let (state, output, encoded) = match result {
        Ok(mut value) => {
            let output = show(&value);
            ("ok", output, write(&mut value).map_or("-".into(), |b| text(&b, input)))
        }
        Err(e) => ("err", error(&e), "-".into()),
    };
    let used = input.len() - d.reader().remaining().len();
    [state.into(), output, used.to_string(), d.bytes_read().to_string(), encoded, calls]
}

/// Size `value` with `room` bytes left in the counter, or write it into a vector of capacity `room`.
fn special<E: Encode>(value: &E, grow: bool, room: usize, input: &[u8], skip: usize) -> [String; 4] {
    if grow {
        let mut e = EncoderImpl::new(VecWriter::with_capacity(room), standard());
        let ((), calls) = recorded(|| value.encode(&mut e).unwrap());
        let out = e.into_writer().into_inner();
        return ["ok".into(), out.capacity().to_string(), text(&out[skip..], input), calls];
    }
    let start = u64::MAX - room as u64;
    let mut e = EncoderImpl::new(SizeWriter::with_initial(start), standard());
    let state = match value.encode(&mut e) {
        Ok(()) => "ok",
        Err(EncodeError::Other("size overflow")) => "overflow",
        Err(other) => panic!("{other:?}"),
    };
    [state.into(), (e.into_writer().bytes_written - start).to_string(), "-".into(), "-".into()]
}

/// Keep the last row of each signer, in signer order, as the target's vote maps do.
fn normalize(row: &mut BlobRow) {
    let BlockParentWire::Quorum(q) = &mut row.header.parent else { panic!("timeout parent") };
    let kept: BTreeMap<_, _> = q.votes.drain(..).map(|r| (r.0, r)).collect();
    q.votes.extend(kept.into_values());
}

fn rust_line(op: &str, what: &str, input: &[u8], limit: Option<usize>) -> Line {
    match op {
        "rows" => {
            if let "room" | "grow" = what {
                let mut d = DecoderImpl::new(SliceReader::new(input), standard());
                let rows = Rows::decode(&mut d).unwrap();
                // The size pass 0x232d8b0 starts after the variant number, the write pass 0x2787e80 before it.
                let [state, output, encoded, calls] = if what == "room" {
                    special(&rows, false, limit.unwrap(), input, 0)
                } else {
                    special(&Batch(&rows), true, limit.unwrap(), input, 1)
                };
                return [state, output, input.len().to_string(), d.bytes_read().to_string(), encoded, calls];
            }
            let show = |v: &Rows| format!("{}/{}", v.len(), v.capacity());
            run(input, limit, Rows::decode, show, |v| Some(encode_to_vec(&*v, standard()).unwrap()))
        }
        "request" => {
            if let "room" | "grow" = what {
                let mut d = DecoderImpl::new(SliceReader::new(input), standard());
                let value = GossipRpcRequest::decode(&mut d).unwrap();
                let [state, output, encoded, calls] = special(&value, what == "grow", limit.unwrap(), input, 0);
                return [state, output, input.len().to_string(), d.bytes_read().to_string(), encoded, calls];
            }
            run(input, limit, GossipRpcRequest::decode, |_| "value".into(), |v| Some(encode_to_vec(*v, standard()).unwrap()))
        }
        "keyed" => {
            let config = limit.map_or(standard(), |n| standard().with_limit_bytes(n as u64));
            let (result, calls) = recorded(|| decode_from_slice::<(u64, [u8; 32])>(input, config));
            match result {
                Ok((value, used)) => {
                    let encoded = text(&encode_to_vec(value, standard()).unwrap(), input);
                    ["ok".into(), "value".into(), used.to_string(), "-".into(), encoded, calls]
                }
                Err(e) => ["err".into(), error(&e), "-".into(), "-".into(), "-".into(), calls],
            }
        }
        "reply" => run(
            input,
            limit,
            decode_reply,
            |v| v.as_ref().map_or("none".into(), |rows| format!("{}/{}", rows.len(), rows.capacity())),
            |v| {
                v.iter_mut().flatten().for_each(normalize);
                Some(encode_to_vec(&*v, standard()).unwrap())
            },
        ),
        "octet" => run(input, limit, u8::decode, |v| v.to_string(), |_| None),
        other => panic!("unknown decoder {other}"),
    }
}

#[test]
fn page_request_and_reply_codecs_match_node115() {
    let mut lines = ROWS.lines();
    assert_eq!(
        lines.next().unwrap(),
        "case\tkind\tinput\tlimit\trefuse\tstatus\toutput\tconsumed\tbytes_read\tencoded\tcalls"
    );
    let mut seen = BTreeMap::<String, usize>::new();
    let mut different = Vec::new();
    let mut last = Vec::new();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 11, "{line}");
        let input = input_of(f[2], &mut last);
        let (op, what) = f[1].split_once(':').unwrap();
        if op == "page" || f[5] == "noreturn" {
            continue; // compared in net-utils; refused allocations do not return
        }
        *seen.entry(op.to_string()).or_default() += 1;
        let limit = (f[3] != "-").then(|| f[3].parse().unwrap());
        let mut got = rust_line(op, what, &input, limit);
        if op == "reply" {
            got[5] = f[10].to_string(); // this row type owns other containers than the target's
        }
        let want: Line = std::array::from_fn(|i| f[5 + i].to_string());
        if got != want {
            different.push(format!("case {} {}: {got:?} != {want:?}", f[0], f[1]).chars().take(900).collect::<String>());
        }
    }
    assert!(different.is_empty(), "{} rows differ, first: {:#?}", different.len(), &different[..different.len().min(6)]);
    let counts: Vec<String> = seen.iter().map(|(k, n)| format!("{k}={n}")).collect();
    assert_eq!(counts.join(", "), ROW_COUNTS);
}

const ROW_COUNTS: &str = "keyed=98, octet=11, reply=1240, request=166, rows=1264";
