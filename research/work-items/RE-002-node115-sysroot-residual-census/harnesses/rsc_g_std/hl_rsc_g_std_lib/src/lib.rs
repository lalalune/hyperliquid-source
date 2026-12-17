//! Partition G: std's own backtrace symbolizer (std::backtrace_rs::symbolize::gimli), reached through
//! `std::backtrace::Backtrace::force_capture` and its `Display` impl. The matched functions
//! (`Cache::with_global::<resolve::{closure#1}>`, the addr2line `LazyFunction`/`LazyLines`
//! `OnceCell::try_init` instantiations over gimli `EndianSlice<LittleEndian>`, gimli `Context::new`)
//! are instantiated inside std over std/gimli/addr2line types only; no harness type or closure reaches them.
//!
//! `with_global` only matches when its std callees have their #115 form: `sys::fs::metadata` and
//! `gimli::mmap` keep the `run_with_cstr_allocating` callback argument only when the harness also
//! calls `fs::metadata`/`File::open` (ThinLTO then exports those helpers instead of specialising them),
//! and `<&File as Read>::read_to_string` loses its `from_utf8` landing pad only with the broad std
//! usage of `touch_std` (the std part of RE-002-node115-thinlto-std-vendor-census/sv1).
//! The global allocator is declared in this library crate (as in #115's GOT-form allocator calls).
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BinaryHeap, HashMap, VecDeque};
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::{Arc, Condvar, Mutex, RwLock};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn backtrace_len() -> usize {
    let bt = std::backtrace::Backtrace::force_capture();
    format!("{bt}").len()
}

#[inline(never)]
pub fn link_of(p: &str) -> usize {
    match std::fs::read_link(p) {
        Ok(b) => b.as_os_str().len(),
        Err(_) => 0,
    }
}

#[inline(never)]
pub fn canon_of(p: &str) -> usize {
    match std::fs::canonicalize(p) {
        Ok(b) => b.as_os_str().len(),
        Err(_) => 0,
    }
}

#[inline(never)]
pub fn meta_len(p: &str) -> u64 {
    match std::fs::metadata(p) {
        Ok(m) => m.len(),
        Err(_) => 0,
    }
}

#[inline(never)]
pub fn read_text(p: &str) -> usize {
    let file = match File::open(p) {
        Ok(f) => f,
        Err(_) => return 0,
    };
    let mut s = String::new();
    match (&file).read_to_string(&mut s) {
        Ok(n) => n,
        Err(_) => 0,
    }
}

#[inline(never)]
pub fn read_bytes(p: &str) -> usize {
    let file = match File::open(p) {
        Ok(f) => f,
        Err(_) => return 0,
    };
    let mut v = Vec::new();
    match (&file).read_to_end(&mut v) {
        Ok(n) => n,
        Err(_) => 0,
    }
}

/// Broad std-only usage (the std part of RE-002-node115-thinlto-std-vendor-census/sv1's
/// `touch_std`), so the std CGU sees a #115-like set of live std entry points.
#[inline(never)]
pub fn touch_std(arg: &str) {
    let bt = std::backtrace::Backtrace::force_capture();
    let _ = core::hint::black_box(format!("{bt}"));
    if let Ok(mut f) = std::fs::OpenOptions::new().read(true).open(arg) {
        let mut s = String::new();
        let _ = f.read_to_string(&mut s);
        let mut r = BufReader::new(f);
        let mut line = String::new();
        let _ = r.read_line(&mut line);
        let _ = core::hint::black_box((s, line));
    }
    if let Ok(f) = std::fs::File::create(arg) {
        let mut w = BufWriter::new(f);
        let _ = w.write_all(arg.as_bytes());
        let _ = w.flush();
    }
    let _ = core::hint::black_box(std::fs::read_dir(arg));
    let _ = core::hint::black_box(std::fs::metadata(arg));
    let _ = core::hint::black_box(std::fs::canonicalize(arg));
    let _ = core::hint::black_box(std::fs::create_dir_all(arg));
    let _ = core::hint::black_box(std::fs::remove_file(arg));
    let _ = core::hint::black_box(std::env::var(arg));
    let _ = core::hint::black_box(std::env::current_dir());
    let _ = core::hint::black_box(std::env::current_exe());
    let _ = core::hint::black_box(std::process::Command::new(arg).arg("--x").output());
    if let Ok(l) = TcpListener::bind(arg) {
        let _ = core::hint::black_box(l.accept());
    }
    if let Ok(mut s) = TcpStream::connect(arg) {
        let mut b = [0u8; 16];
        let _ = s.read(&mut b);
        let _ = s.write(&b);
    }
    if let Ok(u) = UdpSocket::bind(arg) {
        let mut b = [0u8; 16];
        let _ = u.recv_from(&mut b);
    }
    let m = Arc::new((Mutex::new(0u64), Condvar::new()));
    let rw = Arc::new(RwLock::new(Vec::<String>::new()));
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let m2 = m.clone();
    let h = std::thread::spawn(move || {
        let mut g = m2.0.lock().unwrap();
        *g += 1;
        m2.1.notify_all();
    });
    let _ = tx.send(arg.to_string());
    let _ = core::hint::black_box(rx.recv());
    rw.write().unwrap().push(arg.to_string());
    let _ = h.join();
    let mut hm = HashMap::<String, u64>::new();
    hm.insert(arg.to_string(), 1);
    let mut bm = BTreeMap::<String, u64>::new();
    bm.insert(arg.to_string(), 1);
    let mut vd = VecDeque::<u64>::new();
    vd.push_back(1);
    let mut bh = BinaryHeap::<u64>::new();
    bh.push(1);
    let _ = core::hint::black_box((hm, bm, vd, bh, std::time::SystemTime::now(), std::time::Instant::now()));
    let _ = core::hint::black_box(std::fs::copy(arg, arg));
    let _ = core::hint::black_box(std::fs::rename(arg, arg));
    let _ = core::hint::black_box(std::fs::read_link(arg));
    let _ = core::hint::black_box(std::fs::symlink_metadata(arg));
    let _ = core::hint::black_box(std::fs::hard_link(arg, arg));
    let _ = core::hint::black_box(arg.parse::<std::net::IpAddr>());
    let _ = core::hint::black_box(arg.parse::<std::net::SocketAddr>());
    let _ = core::hint::black_box(arg.parse::<f64>());
    let _ = core::hint::black_box(arg.parse::<i128>());
    let _ = core::hint::black_box(std::panic::catch_unwind(|| core::hint::black_box(arg.len())));
    let _ = core::hint::black_box(std::env::vars().collect::<Vec<_>>());
    let _ = core::hint::black_box(std::env::args_os().collect::<Vec<_>>());
    let _ = core::hint::black_box(std::thread::Builder::new().name(arg.to_string()).spawn(|| ()));
    let _ = core::hint::black_box(std::io::Cursor::new(arg.as_bytes()).lines().count());
    let _ = core::hint::black_box(std::path::PathBuf::from(arg).components().count());
}

pub fn run_all(n: usize) -> usize {
    let mut acc = 0;
    if n == 5 {
        acc += link_of("/proc/self/exe") + canon_of(".");
    }
    if n == 6 {
        acc += meta_len("/proc/self/exe") as usize + read_text("/proc/self/maps") + read_bytes("/proc/self/exe");
    }
    if n == 7 {
        acc += backtrace_len();
    }
    if n == 9 {
        touch_std("run");
    }
    acc
}
