//! Shape of the raw iterator of rocksdb 0.21.0 (Apache-2.0), reduced to the calls the scan makes.
//! The C functions are declared only; nothing here is linked against RocksDB or run.
use std::{ffi::c_char, marker::PhantomData, ptr::NonNull};
extern "C" {
    fn rocksdb_readoptions_create() -> *mut u8;
    fn rocksdb_readoptions_destroy(o: *mut u8);
    fn rocksdb_create_iterator(db: *mut u8, o: *const u8) -> *mut u8;
    fn rocksdb_iter_destroy(i: *mut u8);
    fn rocksdb_iter_valid(i: *const u8) -> u8;
    fn rocksdb_iter_seek(i: *mut u8, k: *const c_char, n: usize);
    fn rocksdb_iter_seek_for_prev(i: *mut u8, k: *const c_char, n: usize);
    fn rocksdb_iter_next(i: *mut u8);
    fn rocksdb_iter_prev(i: *mut u8);
    fn rocksdb_iter_key(i: *const u8, n: *mut usize) -> *const c_char;
    fn rocksdb_iter_value(i: *const u8, n: *mut usize) -> *const c_char;
}
pub struct ReadOptions { upper: Option<Vec<u8>>, lower: Option<Vec<u8>>, inner: *mut u8 }
impl Default for ReadOptions { fn default() -> Self { unsafe { Self { upper: None, lower: None, inner: rocksdb_readoptions_create() } } } }
impl Drop for ReadOptions { fn drop(&mut self) { unsafe { rocksdb_readoptions_destroy(self.inner) } } }
pub struct Common<T> { inner: T, pub opts: [usize; 6] }
pub type DB = Common<Raw>;
pub struct Raw(*mut u8);
pub trait Access { unsafe fn create_iterator(&self, o: &ReadOptions) -> *mut u8; }
pub trait Inner { fn inner(&self) -> *mut u8; }
impl Inner for Raw { fn inner(&self) -> *mut u8 { self.0 } }
impl<T: Inner> Access for Common<T> { unsafe fn create_iterator(&self, o: &ReadOptions) -> *mut u8 { rocksdb_create_iterator(self.inner.inner(), o.inner) } }
impl<T: Inner> Common<T> { pub fn raw_iterator<'a: 'b, 'b>(&'a self) -> RawIter<'b, Self> { let o = ReadOptions::default(); RawIter::new(self, o) } }
pub struct RawIter<'a, D: Access> { inner: NonNull<u8>, _readopts: ReadOptions, db: PhantomData<&'a D> }
impl<'a, D: Access> RawIter<'a, D> {
    pub(crate) fn new(db: &D, readopts: ReadOptions) -> Self { let inner = unsafe { db.create_iterator(&readopts) }; Self::from_inner(inner, readopts) }
    fn from_inner(inner: *mut u8, readopts: ReadOptions) -> Self { let inner = NonNull::new(inner).unwrap(); Self { inner, _readopts: readopts, db: PhantomData } }
    pub fn valid(&self) -> bool { unsafe { rocksdb_iter_valid(self.inner.as_ptr()) != 0 } }
    pub fn seek<K: AsRef<[u8]>>(&mut self, key: K) { let key = key.as_ref(); unsafe { rocksdb_iter_seek(self.inner.as_ptr(), key.as_ptr() as *const c_char, key.len()) } }
    pub fn seek_for_prev<K: AsRef<[u8]>>(&mut self, key: K) { let key = key.as_ref(); unsafe { rocksdb_iter_seek_for_prev(self.inner.as_ptr(), key.as_ptr() as *const c_char, key.len()) } }
    pub fn next(&mut self) { unsafe { rocksdb_iter_next(self.inner.as_ptr()) } }
    pub fn prev(&mut self) { unsafe { rocksdb_iter_prev(self.inner.as_ptr()) } }
    pub fn key(&self) -> Option<&[u8]> { if self.valid() { Some(self.key_impl()) } else { None } }
    pub fn value(&self) -> Option<&[u8]> { if self.valid() { Some(self.value_impl()) } else { None } }
    fn key_impl(&self) -> &[u8] { unsafe { let mut n = 0; let p = rocksdb_iter_key(self.inner.as_ptr(), &mut n); std::slice::from_raw_parts(p as *const u8, n) } }
    fn value_impl(&self) -> &[u8] { unsafe { let mut n = 0; let p = rocksdb_iter_value(self.inner.as_ptr(), &mut n); std::slice::from_raw_parts(p as *const u8, n) } }
}
impl<'a, D: Access> Drop for RawIter<'a, D> { fn drop(&mut self) { unsafe { rocksdb_iter_destroy(self.inner.as_ptr()) } } }
