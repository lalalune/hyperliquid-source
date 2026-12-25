//! Shape of the rocksdb 0.21.0 batch wrapper.
use std::ffi::c_char;
extern "C" {
    fn rocksdb_writebatch_create() -> *mut u8;
    fn rocksdb_writebatch_destroy(b: *mut u8);
    fn rocksdb_writebatch_put(b: *mut u8, k: *const c_char, n: usize, v: *const c_char, m: usize);
    fn rocksdb_write(db: *mut u8, b: *mut u8, e: *mut *mut c_char);
}
pub struct WriteBatch { inner: *mut u8 }
impl Default for WriteBatch { fn default() -> Self { Self { inner: unsafe { rocksdb_writebatch_create() } } } }
impl Drop for WriteBatch { fn drop(&mut self) { unsafe { rocksdb_writebatch_destroy(self.inner) } } }
impl WriteBatch {
    pub fn put<K: AsRef<[u8]>, V: AsRef<[u8]>>(&mut self, key: K, value: V) {
        let key = key.as_ref();
        let value = value.as_ref();
        unsafe { rocksdb_writebatch_put(self.inner, key.as_ptr() as *const c_char, key.len(), value.as_ptr() as *const c_char, value.len()) }
    }
}
pub enum Error { Message(String), A, B }
pub struct Common<T> { inner: T, pub opts: [usize; 6] }
pub type DB = Common<Raw>;
pub struct Raw(*mut u8);
pub trait Inner { fn inner(&self) -> *mut u8; }
impl Inner for Raw { fn inner(&self) -> *mut u8 { self.0 } }
impl<T: Inner> Common<T> {
    pub fn write(&self, b: WriteBatch) -> Result<(), Error> {
        let mut e = std::ptr::null_mut();
        unsafe { rocksdb_write(self.inner.inner(), b.inner, &mut e) };
        if e.is_null() { Ok(()) } else { Err(Error::Message(unsafe { std::ffi::CStr::from_ptr(e) }.to_string_lossy().into_owned())) }
    }
}
