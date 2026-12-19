use std::fmt;
use std::io;

pub struct Adapter<'a, T: ?Sized> { inner: &'a mut T, error: io::Result<()> }
impl<T: io::Write + ?Sized> fmt::Write for Adapter<'_, T> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        match self.inner.write_all(s.as_bytes()) { Ok(()) => Ok(()), Err(e) => { self.error = Err(e); Err(fmt::Error) } }
    }
}
pub fn wf<T: io::Write + ?Sized>(this: &mut T, args: fmt::Arguments<'_>) -> io::Result<()> {
    let mut output = Adapter { inner: this, error: Ok(()) };
    match fmt::write(&mut output, args) {
        Ok(()) => Ok(()),
        Err(..) => if output.error.is_err() { output.error } else { panic!("formatter error") },
    }
}
pub struct Wide<'a, T: ?Sized> { inner: &'a mut T, n: usize, error: io::Result<()> }
impl<T: io::Write + ?Sized> fmt::Write for Wide<'_, T> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.n += s.len();
        match self.inner.write_all(s.as_bytes()) { Ok(()) => Ok(()), Err(e) => { self.error = Err(e); Err(fmt::Error) } }
    }
}
pub fn ww(this: &mut V, args: fmt::Arguments<'_>) -> io::Result<usize> {
    let mut output = Wide { inner: this, n: 0, error: Ok(()) };
    match fmt::write(&mut output, args) { Ok(()) => Ok(output.n), Err(..) => output.error.map(|_| 0) }
}
pub struct V(pub Vec<u8>);
impl io::Write for V {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> { self.0.extend_from_slice(b); Ok(b.len()) }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
    fn write_all(&mut self, b: &[u8]) -> io::Result<()> { self.0.extend_from_slice(b); Ok(()) }
}
pub fn a2(x: &mut V, a: fmt::Arguments<'_>) -> io::Result<()> { wf(x, a) }
#[inline(never)] pub fn o1(a: io::Result<()>) -> bool { a.is_ok() }
#[inline(never)] pub fn o2(a: io::Result<()>, b: io::Result<()>) -> bool { a.is_ok() && b.is_ok() }
#[inline(never)] pub fn o3(a: io::Result<()>, b: io::Result<()>, c: io::Result<()>) -> bool { a.is_ok() || b.is_ok() || c.is_ok() }

pub struct Quiet(pub u64, pub u64);
impl Drop for Quiet { fn drop(&mut self) {} }
impl fmt::Debug for Quiet { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(if self.0 == self.1 { "a" } else { "b" }) } }
pub fn quiet(a: u64) -> Box<dyn fmt::Debug> { Box::new(Quiet(a, 1)) }
