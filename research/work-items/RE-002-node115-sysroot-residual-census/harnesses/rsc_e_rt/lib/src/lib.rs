//! std-only probes for the E-std-runtime residual partition of node #115.
#![forbid(unsafe_code)]
use std::cell::RefCell;
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::time::Duration;

#[inline(never)]
pub fn bw_file_all(w: &mut BufWriter<File>, b: &[u8]) -> io::Result<()> { w.write_all(b) }
#[inline(never)]
pub fn bw_file_write(w: &mut BufWriter<File>, b: &[u8]) -> io::Result<usize> { w.write(b) }
#[inline(never)]
pub fn bw_file_flush(w: &mut BufWriter<File>) -> io::Result<()> { w.flush() }
#[inline(never)]
pub fn bw_file_fmt(w: &mut BufWriter<File>, x: u64) -> io::Result<()> { write!(w, "{x} {}", x ^ 7) }
#[inline(never)]
pub fn file_fmt(f: &mut File, x: u64) -> io::Result<()> { writeln!(f, "{x}") }
#[inline(never)]
pub fn file_all(f: &mut File, b: &[u8]) -> io::Result<()> { f.write_all(b) }
pub fn dyn_writer(path: &str) -> io::Result<Box<dyn Write>> { Ok(Box::new(BufWriter::new(File::create(path)?))) }
pub fn dyn_writer_cap(path: &str, cap: usize) -> io::Result<Box<dyn Write + Send>> {
    Ok(Box::new(BufWriter::with_capacity(cap, File::create(path)?)))
}
pub fn cmd(p: &str) -> io::Result<std::process::ExitStatus> {
    std::process::Command::new(p).arg("a").env("K", "V").status()
}
pub fn cmd_out(p: &str) -> io::Result<std::process::Output> { std::process::Command::new(p).args(["x", "y"]).output() }
#[inline(never)]
pub fn join(v: &[String]) -> String { v.join(", ") }
#[inline(never)]
pub fn join_str(v: &[&str]) -> String { v.join("/") }
thread_local! { static TL: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) }; }
pub fn tl_push(s: String) -> usize { TL.with(|v| { v.borrow_mut().push(s); v.borrow().len() }) }
#[inline(never)]
pub fn sleep(d: Duration) { std::thread::sleep(d) }
pub fn spawn_join(n: u64) -> u64 { std::thread::spawn(move || n.wrapping_mul(3)).join().unwrap() }
pub fn spawn_named(n: u64) -> u64 {
    std::thread::Builder::new().name(format!("w{n}")).spawn(move || n + 1).unwrap().join().unwrap()
}
pub fn stdout_fmt(x: u64) -> io::Result<()> { let mut o = io::stdout().lock(); writeln!(o, "{x}") }
pub fn stderr_fmt(x: u64) -> io::Result<()> { writeln!(io::stderr(), "{x}") }

// ---- v2 additions ----
/// io::Result::expect on the BufWriter<File> paths gives drop_in_place<io::Error> a `&dyn Debug`
/// vtable reference (as `thread::spawn(..).expect(..)` does next to 0x1533e80 in #115).
#[inline(never)]
pub fn bw_file_all_expect(w: &mut BufWriter<File>, b: &[u8]) { w.write_all(b).expect("write_all") }
#[inline(never)]
pub fn bw_file_flush_expect(w: &mut BufWriter<File>) { w.flush().expect("flush") }
pub fn bw_file_new_expect(p: &str) -> BufWriter<File> { BufWriter::new(File::create(p).expect("create")) }

pub mod sets {
    use std::collections::BTreeSet;
    use std::net::Ipv4Addr;
    #[inline(never)]
    pub fn d20_set(a: &BTreeSet<[u8; 20]>, b: &BTreeSet<[u8; 20]>) -> BTreeSet<[u8; 20]> { a.difference(b).cloned().collect() }
    #[inline(never)]
    pub fn d20_set_copied(a: &BTreeSet<[u8; 20]>, b: &BTreeSet<[u8; 20]>) -> BTreeSet<[u8; 20]> { a.difference(b).copied().collect() }
    #[inline(never)]
    pub fn d20_vec<'a>(a: &'a BTreeSet<[u8; 20]>, b: &'a BTreeSet<[u8; 20]>) -> Vec<&'a [u8; 20]> { a.difference(b).collect() }
    #[inline(never)]
    pub fn d20_vec_cloned(a: &BTreeSet<[u8; 20]>, b: &BTreeSet<[u8; 20]>) -> Vec<[u8; 20]> { a.difference(b).cloned().collect() }
    #[inline(never)]
    pub fn d4_vec<'a>(a: &'a BTreeSet<[u8; 4]>, b: &'a BTreeSet<[u8; 4]>) -> Vec<&'a [u8; 4]> { a.difference(b).collect() }
    #[inline(never)]
    pub fn d4_set(a: &BTreeSet<[u8; 4]>, b: &BTreeSet<[u8; 4]>) -> BTreeSet<[u8; 4]> { a.difference(b).cloned().collect() }
    #[inline(never)]
    pub fn dip_vec<'a>(a: &'a BTreeSet<Ipv4Addr>, b: &'a BTreeSet<Ipv4Addr>) -> Vec<&'a Ipv4Addr> { a.difference(b).collect() }
    #[inline(never)]
    pub fn dip_set(a: &BTreeSet<Ipv4Addr>, b: &BTreeSet<Ipv4Addr>) -> BTreeSet<Ipv4Addr> { a.difference(b).cloned().collect() }
    pub fn build20(v: &[String]) -> BTreeSet<[u8; 20]> {
        v.iter().map(|s| { let mut k = [0u8; 20]; for (i, c) in s.bytes().take(20).enumerate() { k[i] = c; } k }).collect()
    }
    pub fn build4(v: &[String]) -> BTreeSet<[u8; 4]> { v.iter().map(|s| (s.len() as u32).to_be_bytes()).collect() }
    pub fn buildip(v: &[String]) -> BTreeSet<Ipv4Addr> { v.iter().map(|s| Ipv4Addr::from(s.len() as u32)).collect() }
}
