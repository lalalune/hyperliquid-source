//! rtabort users (lazy thread_local destructor, Packet<String>) plus io-heavy local modules writing to
//! files and stderr, so std::io generics get several CGUs. Default codegen-units.
#![forbid(unsafe_code)]
use std::cell::RefCell;
thread_local! { static L: RefCell<Vec<String>> = RefCell::new(Vec::with_capacity(4)); }
pub fn push(s: String) -> usize { L.with(|v| { v.borrow_mut().push(s); v.borrow().len() }) }
fn job() -> String { String::from("job") }
pub fn spawn_join() -> usize { std::thread::spawn(job).join().map(|s| s.len()).unwrap_or(0) }
pub mod files {
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, BufWriter, Read, Write};
    pub fn append(p: &str, line: &str) -> io::Result<()> {
        let mut f = OpenOptions::new().create(true).append(true).open(p)?;
        f.write_all(line.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_data()
    }
    pub fn copy_to(p: &str, q: &str) -> io::Result<u64> {
        let mut s = String::new();
        File::open(p)?.read_to_string(&mut s)?;
        let mut w = BufWriter::new(File::create(q)?);
        w.write_all(s.as_bytes())?;
        w.flush()?;
        Ok(s.len() as u64)
    }
    pub fn tidy(p: &str) -> bool {
        let a = fs::remove_file(p).is_ok();
        let b = fs::create_dir_all(p).is_ok();
        let c = fs::remove_dir(p).is_ok();
        a & b & c
    }
    pub fn rotate(p: &str, n: u32) -> io::Result<()> {
        for i in (0..n).rev() {
            let _ = fs::rename(format!("{p}.{i}"), format!("{p}.{}", i + 1));
        }
        fs::rename(p, format!("{p}.0"))
    }
}
pub mod console {
    use std::io::{self, Write};
    pub fn err_line(s: &str) -> io::Result<()> { let mut e = io::stderr().lock(); e.write_all(s.as_bytes())?; e.write_all(b"\n") }
    pub fn out_line(s: &str, n: u64) -> io::Result<()> { let mut o = io::stdout().lock(); writeln!(o, "{s} {n}")?; o.flush() }
}
