#![no_std]
// Object-only bindings, deliberately never linked to a native library.
extern "C" {
    fn rocksdb_env_destroy(handle: *mut ());
    fn rocksdb_cache_destroy(handle: *mut ());
}

pub struct Env(*mut ());
pub struct Cache(*mut ());

impl Drop for Env {
    fn drop(&mut self) {
        // Each private wrapper owns the corresponding native handle.
        unsafe { rocksdb_env_destroy(self.0) }
    }
}

impl Drop for Cache {
    fn drop(&mut self) {
        unsafe { rocksdb_cache_destroy(self.0) }
    }
}
