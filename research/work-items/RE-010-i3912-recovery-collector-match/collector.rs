//! RE-010 #3912. Isolated 0x3713300 collector and replay harness adapted from
//! RE-010-node115-action-recovery-collector/collector.rs.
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

#[repr(C, packed(8))]
pub struct Signed {
    // Opaque copy of the expiry flag and payload. The harness initializes both words.
    expiry: u128,
    action: [u64; 30],
    signature: [u64; 9],
    nonce: u64,
    vault: Option<Address>,
    frontend: bool,
}

struct Context {
    vault: Option<Address>,
    nonce: u64,
    expiry: u128,
}

#[repr(C)]
pub struct Work<'a> {
    items: std::slice::Iter<'a, Signed>,
    chain: &'a &'a u8,
}

#[repr(C)]
pub struct Sink<'a> {
    buf: &'a mut [MaybeUninit<Item>],
    n: usize,
}

impl Sink<'_> {
    fn consume(mut self, item: Item) -> Self {
        assert!(
            self.n < self.buf.len(),
            "too many values pushed to consumer"
        );
        self.buf[self.n].write(item);
        self.n += 1;
        self
    }
}

impl Drop for Sink<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        // SAFETY: Sink starts empty. Only consume extends the initialized prefix,
        // after writing a complete item. It has exclusive access for its lifetime.
        unsafe {
            std::ptr::drop_in_place(std::ptr::slice_from_raw_parts_mut(
                self.buf.as_mut_ptr().cast::<Item>(),
                self.n,
            ));
        }
    }
}

#[no_mangle]
pub fn batch<'a>(mut sink: Sink<'a>, job: Work<'_>) -> Sink<'a> {
    let mut items = job.items;
    let chain = job.chain;
    while let Some(result) = items.next().and_then(|a| projection::recover(a, **chain)) {
        sink = sink.consume(result);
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
    assert_eq!(context.expiry as u64, (i >> 2) & 1);
    if i & 4 != 0 {
        assert_eq!((context.expiry >> 64) as u64, !i);
    }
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

mod projection {
    use super::*;
    pub(super) fn recover(a: &Signed, ch: u8) -> Option<Item> {
        process(
            &a.action,
            ch,
            Context {
                vault: a.vault,
                nonce: a.nonce,
                expiry: a.expiry,
            },
            &a.signature,
        )
    }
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
    assert_eq!(offset_of!(Context, vault), 24);
    assert_eq!(offset_of!(Context, expiry), 0);
    assert_eq!(offset_of!(Context, nonce), 16);
    assert_eq!(size_of::<Context>(), 48);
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
        let mut buf = Vec::with_capacity(cap);
        buf.resize_with(cap, MaybeUninit::uninit);
        let mut sink = Sink {
            buf: &mut buf,
            n: 0,
        };
        for (i, &tag) in prefix.iter().enumerate() {
            sink = sink.consume(item(tag, i));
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
                expiry: if i & 4 == 0 {
                    0
                } else {
                    1 | (u128::from(!i) << 64)
                },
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
                        match unsafe { done.buf[i].assume_init_ref() } {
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
