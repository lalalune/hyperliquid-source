use node115_bridge_request_abi::words::{encode, Leaf::*, Value, Value::*};
use std::io::BufRead;

fn parse<'a>(data: &mut &'a [u8]) -> Value<'a> {
    let tag = data[0];
    let n = u16::from_le_bytes([data[1], data[2]]) as usize;
    *data = &data[3..];
    if tag >= 7 {
        let children = (0..n).map(|_| parse(data)).collect();
        return match tag {
            7 => FixedArray(children),
            8 => Array(children),
            9 => Tuple(children),
            _ => unreachable!(),
        };
    }
    let (b, rest) = data.split_at(n);
    *data = rest;
    Scalar(match tag {
        0 => Address(b.try_into().unwrap()),
        1 => Fixed(b),
        2 => Bytes(b),
        3 => Signed(b.try_into().unwrap()),
        4 => Unsigned(b.try_into().unwrap()),
        5 => Flag(b[0]),
        6 => Text(b),
        _ => unreachable!(),
    })
}

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

struct Monitor;
#[global_allocator]
static MONITOR: Monitor = Monitor;
static ACTIVE: AtomicBool = AtomicBool::new(false);
static N: AtomicUsize = AtomicUsize::new(0);
static EVENTS: [AtomicUsize; 512] = [const { AtomicUsize::new(0) }; 512];

fn record(size: usize, free: bool) {
    if ACTIVE.load(SeqCst) {
        let i = N.fetch_add(1, SeqCst);
        if i < EVENTS.len() {
            EVENTS[i].store(size.wrapping_mul(2) | free as usize, SeqCst);
        }
    }
}

// SAFETY: forward unchanged to System. Logging uses only static atomic storage.
unsafe impl GlobalAlloc for Monitor {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(layout.size(), false);
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        record(layout.size(), true);
        System.dealloc(ptr, layout)
    }
}
fn main() {
    for line in std::io::stdin().lock().lines() {
        let hex = line.unwrap();
        let bytes = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect::<Vec<_>>();
        let mut data = bytes.as_slice();
        let mut values = Vec::new();
        while !data.is_empty() {
            values.push(parse(&mut data));
        }
        N.store(0, SeqCst);
        ACTIVE.store(true, SeqCst);
        let words = encode(&values).unwrap();
        ACTIVE.store(false, SeqCst);
        for e in &EVENTS[..N.load(SeqCst)] {
            let n = e.load(SeqCst);
            print!(" {}{}", if n & 1 == 0 { "+" } else { "-" }, n >> 1);
        }
        println!(" ={}", words.len());
    }
}
