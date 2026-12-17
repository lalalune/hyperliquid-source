//! Isolated layout and drop experiment for 0x3713300 and 0x36d1860.
//! The mock action and error payloads hold probe indices, never live data.
use std::cell::RefCell;
use std::mem::MaybeUninit;
use std::panic::{catch_unwind, AssertUnwindSafe};

type Address = [u8; 20];
type Item = Result<Address, Error>;

#[repr(C, align(16))]
struct Record {
    index: usize,
    opaque: [u8; 88],
}

// All 418 native error discriminants with an opaque aligned payload.
include!("tags.rs");

#[derive(Default)]
struct Trace {
    calls: usize,
    drops: Vec<usize>,
    fault: Option<usize>,
}

thread_local! {
    static TRACE: RefCell<Trace> = RefCell::default();
}

#[inline(never)]
fn release(e: &mut Error) {
    let (_, data) = std::hint::black_box(e).fields();
    TRACE.with_borrow_mut(|t| {
        t.drops.push(data.index);
        if Some(data.index) == t.fault {
            panic!("drop")
        }
    });
}

impl Drop for Error {
    fn drop(&mut self) {
        release(self)
    }
}

#[repr(C)]
pub struct Signed {
    expiry: Option<u64>,
    action: [u64; 30],
    signature: [u64; 9],
    nonce: u64,
    vault: Option<Address>,
    frontend: bool,
}

#[repr(align(16))]
struct Context {
    nonce: u64,
    expiry: Option<u64>,
    vault: Option<Address>,
}

#[repr(C)]
pub struct Work<'a> {
    items: std::slice::Iter<'a, Signed>,
    chain: &'a &'a u8,
}

#[repr(C)]
pub struct Sink<'a> {
    buf: *mut Item,
    cap: usize,
    lifetime: std::marker::PhantomData<&'a mut [Item]>,
    n: usize,
}

impl<'a> Sink<'a> {
    fn new(buf: &'a mut [MaybeUninit<Item>]) -> Self {
        Self {
            buf: buf.as_mut_ptr().cast(),
            cap: buf.len(),
            lifetime: std::marker::PhantomData,
            n: 0,
        }
    }

    // SAFETY: (buf, cap, n) must be a snapshot of this sink at the call.
    unsafe fn append(mut self, buf: *mut Item, cap: usize, n: usize, item: Item) -> Self {
        assert!(n < cap, "too many values pushed to consumer");
        // SAFETY: The checked index is the first uninitialized slot. The
        // exclusive borrow from new lasts until the returned sink drops.
        unsafe { buf.add(n).write(item) };
        self.n = n + 1;
        self
    }
}

impl Drop for Sink<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        // SAFETY: Sink starts empty. Only append extends the initialized prefix,
        // after writing a complete item. It has exclusive access for its lifetime.
        unsafe {
            std::ptr::drop_in_place(std::ptr::slice_from_raw_parts_mut(self.buf, self.n));
        }
    }
}

#[no_mangle]
pub fn batch<'a>(mut sink: Sink<'a>, job: Work<'_>) -> Sink<'a> {
    let mut items = job.items;
    let chain = job.chain;
    let (buf, cap, mut n) = (sink.buf, sink.cap, sink.n);
    while let Some(result) = items.next().and_then(|a| {
        process(
            &a.action,
            **chain,
            Context {
                vault: a.vault,
                nonce: a.nonce,
                expiry: a.expiry,
            },
            &a.signature,
        )
    }) {
        // SAFETY: Only append changes n. It preserves both buf and cap.
        sink = unsafe { sink.append(buf, cap, n, result) };
        n = sink.n;
    }
    sink
}

fn item(tag: u64, index: usize) -> Item {
    if tag == 418 {
        let mut address = [0; 20];
        address[..8].copy_from_slice(&index.to_le_bytes());
        Ok(address)
    } else {
        Err(error(
            tag,
            Record {
                index,
                opaque: [0; 88],
            },
        ))
    }
}

// Test-only callback. The barriers keep the dispatcher and release arguments opaque.
#[inline(never)]
fn process(action: &[u64; 30], chain: u8, context: Context, sig: &[u64; 9]) -> Option<Item> {
    let i = TRACE.with_borrow_mut(|t| {
        t.calls += 1;
        (t.calls - 1) as u64
    });
    assert_eq!(chain, 3);
    assert_eq!(context.nonce, i + 1);
    assert_eq!(context.vault, (i & 1 != 0).then_some([3; 20]));
    assert_eq!(context.expiry, (i & 4 != 0).then_some(!i));
    assert_eq!(sig[0], i);
    std::hint::black_box(match std::hint::black_box(action)[0] {
        u64::MAX => panic!("recover"),
        419 => None,
        tag => Some(item(tag, action[1] as usize)),
    })
}

fn numbers(s: &str) -> Vec<u64> {
    if s == "-" {
        return Vec::new();
    }
    s.split(',')
        .map(|t| t.parse::<i64>().unwrap() as u64)
        .collect()
}

pub fn run(cases: &str) -> usize {
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<Signed>(), 360);
    assert_eq!(offset_of!(Signed, action), 16);
    assert_eq!(offset_of!(Signed, signature), 256);
    assert_eq!(offset_of!(Signed, nonce), 328);
    assert_eq!(offset_of!(Signed, vault), 336);
    assert_eq!(offset_of!(Signed, frontend), 357);
    assert_eq!(size_of::<Item>(), 112);
    assert_eq!(size_of::<Option<Item>>(), 112);
    assert_eq!(size_of::<Context>(), 48);
    assert_eq!(offset_of!(Context, expiry), 0);
    assert_eq!(offset_of!(Context, nonce), 16);
    assert_eq!(offset_of!(Context, vault), 24);
    assert_eq!(size_of::<Sink>(), 24);
    assert_eq!(offset_of!(Sink, buf), 0);
    assert_eq!(offset_of!(Sink, cap), 8);
    assert_eq!(offset_of!(Sink, n), 16);
    let mut checked = 0;
    for line in cases.lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        if f[0] == "raw" || f[5] == "abort" {
            continue;
        }
        let prefix = numbers(f[1]);
        let cap = f[2].parse::<usize>().unwrap();
        let tags = numbers(f[3]);
        let fault = numbers(f[4]).first().map(|i| *i as usize);
        let mut buf: Vec<MaybeUninit<Item>> = Vec::with_capacity(cap);
        buf.resize_with(cap, MaybeUninit::uninit);
        let mut sink = Sink::new(&mut buf);
        for (i, &tag) in prefix.iter().enumerate() {
            let (ptr, cap, n) = (sink.buf, sink.cap, sink.n);
            // SAFETY: All three fields come from the sink moved into append.
            sink = unsafe { sink.append(ptr, cap, n, item(tag, i)) };
        }
        TRACE.replace(Trace {
            fault,
            ..Trace::default()
        });
        let mut records = Vec::new();
        for (j, &tag) in tags.iter().enumerate() {
            let i = j as u64;
            let mut action = [0; 30];
            action[0] = tag;
            action[1] = (prefix.len() + j) as u64;
            records.push(Signed {
                expiry: (i & 4 != 0).then_some(!i),
                action,
                signature: [i; 9],
                nonce: i + 1,
                vault: (i & 1 != 0).then_some([3; 20]),
                frontend: i & 2 != 0,
            });
        }
        let result = catch_unwind(AssertUnwindSafe(|| {
            if f[0] == "cleanup" {
                drop(sink);
                return None;
            }
            Some(batch(
                sink,
                Work {
                    items: records.iter(),
                    chain: &&3,
                },
            ))
        }));
        let trace = TRACE.take();
        assert_eq!(trace.calls, f[6].parse::<usize>().unwrap(), "{line}");
        assert!(
            trace
                .drops
                .iter()
                .copied()
                .eq(numbers(f[7]).into_iter().map(|i| i as usize)),
            "{line}"
        );
        match result {
            Ok(returned) => {
                assert_eq!(f[5], "ok", "{line}");
                if let Some(done) = returned {
                    let expected: Vec<_> = prefix
                        .iter()
                        .chain(tags.iter().take_while(|&&t| t != 419))
                        .collect();
                    assert_eq!(done.n, expected.len());
                    for (i, &tag) in expected.into_iter().enumerate() {
                        // SAFETY: i is in the initialized prefix of a live sink.
                        match unsafe { &*done.buf.add(i) } {
                            Ok(a) => {
                                assert_eq!(tag, 418);
                                assert_eq!(a[..8], i.to_le_bytes());
                            }
                            Err(e) => {
                                let (value, record) = e.fields();
                                assert_eq!((value, record.index), (tag, i));
                            }
                        }
                    }
                }
            }
            Err(e) => {
                let message = e.downcast_ref::<&str>().unwrap();
                let reason = match *message {
                    "too many values pushed to consumer" => "capacity",
                    "drop" => "drop",
                    "recover" => "recover",
                    _ => panic!("unexpected failure"),
                };
                assert_eq!(reason, f[5], "{line}");
            }
        }
        checked += 1;
    }
    checked
}
