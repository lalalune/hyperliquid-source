// MIT; synthetic buffers only. No captured code is linked or executed.
#[path = "recovery.rs"]
mod recovery;
use std::{
    cell::RefCell,
    io::{self, BufRead},
    panic::{catch_unwind, AssertUnwindSafe},
    ptr,
};
#[derive(Default)]
struct Context {
    first: u64,
    second: u64,
    target: u64,
    probe: u64,
    tag: u64,
    market: usize,
    changed: u8,
    events: Vec<u64>,
}
thread_local! { static CTX:RefCell<Context>=RefCell::default(); }
#[unsafe(no_mangle)]
static mut PREMIUM_ONCE: u32 = 0;
#[unsafe(no_mangle)]
extern "C-unwind" fn premium_hash(a: u64, b: u64, key: u64) -> u64 {
    assert_eq!((a, b), (17, 23));
    CTX.with(|c| c.borrow_mut().events.push(10));
    key
}
#[unsafe(no_mangle)]
extern "C-unwind" fn premium_probe(
    _owner: *const u8,
    hash: u64,
    key: *const u64,
) -> recovery::Probe {
    assert_eq!(hash, unsafe { *key });
    CTX.with(|c| {
        let mut c = c.borrow_mut();
        c.events.push(11);
        recovery::Probe {
            tag: c.tag,
            index: c.probe,
        }
    })
}
#[unsafe(no_mangle)]
extern "C-unwind" fn premium_impact(book: *const u8, target: *const u64, side: *const u8) -> u64 {
    CTX.with(|c| {
        let mut c = c.borrow_mut();
        assert_eq!(unsafe { *target }, c.target);
        let offset = side as usize - book as usize;
        if offset == 0xa8 {
            c.events.push(12);
            c.first
        } else {
            assert_eq!(offset, 0xc8);
            c.events.push(13);
            if c.changed != 255 {
                unsafe {
                    *(c.market as *mut u8) = c.changed;
                }
            }
            c.second
        }
    })
}
#[unsafe(no_mangle)]
extern "C-unwind" fn premium_once() {
    CTX.with(|c| c.borrow_mut().events.push(14));
}
#[unsafe(no_mangle)]
extern "C-unwind" fn premium_fault(kind: u64, index: u64, length: u64) -> ! {
    CTX.with(|c| c.borrow_mut().events.extend([20 + kind, index, length]));
    panic!("contract fault")
}
fn put(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}
fn node(keys: &[u64]) -> Box<[u8; 208]> {
    let mut b = Box::new([0u8; 208]);
    b[0x62..0x64].copy_from_slice(&(keys.len() as u16).to_le_bytes());
    for (i, k) in keys.iter().enumerate() {
        put(&mut *b, 8 + 8 * i, *k);
    }
    b
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let v: Vec<u64> = line
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let [asset,oracle,first,second,decimals,mode,map,shape,changed,once,meta_bad]:[u64;11]=v.try_into().unwrap();
        let mut owner = [0u8; 0x170];
        let mut meta = [0u8; 0x58];
        let book = [0u8; 0xe8];
        let mut markets = vec![0u8; (asset as usize % 10000 + 1) * 32];
        let local = asset % 10000;
        markets[local as usize * 32 + 0x1d] = decimals as u8;
        put(&mut meta, 8, markets.as_ptr() as u64);
        put(&mut meta, 0x10, local + 1);
        put(&mut meta, 0x50, asset / 10000);
        if meta_bad == 1 {
            put(&mut meta, 0x50, asset / 10000 + 1);
        }
        if meta_bad == 2 {
            put(&mut meta, 0x10, local);
        }
        put(&mut owner, 0x38, 17);
        put(&mut owner, 0x40, 23);
        put(&mut owner, 0x148, 777);
        owner[0x168] = mode as u8;
        let mut entries = [0u8; 72];
        put(&mut entries, 8, if map == 2 { asset ^ 1 } else { asset });
        put(&mut entries, 16, 333);
        put(&mut entries, 32, asset);
        put(&mut entries, 40, 555);
        put(&mut owner, 8, entries.as_ptr() as u64);
        put(
            &mut owner,
            0x10,
            match map {
                0 => 0,
                1 | 2 => 1,
                _ => 3,
            },
        );
        let mut nodes = Vec::new();
        let height = match shape {
            0 => 0,
            1 => {
                nodes.push(node(&[asset]));
                0
            }
            2 => {
                let mut b = node(&[]);
                put(&mut *b, 8, asset);
                nodes.push(b);
                0
            } // stale key ignored
            3 => {
                nodes.push(node(&[asset]));
                1
            } // match at root before edge reads
            4 | 5 => {
                // valid populated tree, searched child at height 1 or 2
                let leaf = node(&[asset]);
                let sibling = node(&[asset + 2]);
                let mut parent = node(&[asset + 1]);
                put(&mut *parent, 0x68, leaf.as_ptr() as u64);
                put(&mut *parent, 0x70, sibling.as_ptr() as u64);
                nodes.extend([leaf, sibling, parent]);
                if shape == 5 {
                    let extra = node(&[asset + 4]);
                    let mut root = node(&[asset + 3]);
                    put(&mut *root, 0x68, nodes[2].as_ptr() as u64);
                    put(&mut *root, 0x70, extra.as_ptr() as u64);
                    nodes.extend([extra, root]);
                    2
                } else {
                    1
                }
            }
            _ => unreachable!(),
        };
        if let Some(root) = nodes.last() {
            put(&mut owner, 0x150, root.as_ptr() as u64);
        }
        put(&mut owner, 0x158, height);
        let target = match map {
            1 => 333,
            3 | 5 => 555,
            _ => 777,
        };
        CTX.with(|c| {
            *c.borrow_mut() = Context {
                first,
                second,
                target,
                probe: if map == 6 { 3 } else { 1 },
                tag: match map {
                    4 => 0,
                    5 => 3,
                    _ => 1,
                },
                market: markets.as_mut_ptr() as usize + local as usize * 32 + 0x1d,
                changed: changed as u8,
                events: vec![],
            }
        });
        unsafe {
            PREMIUM_ONCE = once as u32;
        }
        let mut out = [0x0123456789abcdef, 0xfedcba9876543210, 0x1122334455667788];
        let ok = catch_unwind(AssertUnwindSafe(|| unsafe {
            let result = recovery::native_premium(
                out.as_mut_ptr(),
                owner.as_ptr(),
                asset,
                oracle,
                book.as_ptr(),
                meta.as_ptr(),
            );
            assert_eq!(result, out.as_mut_ptr());
        }))
        .is_ok();
        print!("{} {} {} {}", u8::from(ok), out[0], out[1], out[2]);
        CTX.with(|c| {
            for e in &c.borrow().events {
                print!(" {e}");
            }
        });
        println!();
    }
}
