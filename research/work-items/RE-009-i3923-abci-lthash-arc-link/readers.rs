#[repr(C)]
struct Db {
    head: [usize; 8],
    handle: *mut u8,
}

#[repr(C)]
struct Maybe { tag: u32, ptr: std::mem::MaybeUninit<Pin> }
struct Pin(*mut u8);
unsafe extern "C" {
    fn rocksdb_pinnableslice_destroy(ptr: *mut u8);
    fn rocksdb_pinnableslice_value(ptr: *mut u8, size: *mut usize) -> *const u8;
}
impl Drop for Pin {
    fn drop(&mut self) { unsafe { rocksdb_pinnableslice_destroy(self.0); } }
}
impl Pin {
    fn as_slice(&self) -> &[u8] {
        unsafe {
            let mut size = 0;
            let ptr = rocksdb_pinnableslice_value(self.0, &mut size);
            std::slice::from_raw_parts(ptr, size)
        }
    }
}

unsafe extern "Rust" {
    fn ext_get_pinned(handle: *mut u8, key: Vec<u8>) -> Result<Maybe, String>;
}
#[inline(never)]
unsafe fn get_pinned(handle: *mut u8, key: Vec<u8>) -> Result<Maybe, String> {
    ext_get_pinned(handle, key)
}

macro_rules! table {
    ($key:ty,$value:ty,$read:ident,$keyfn:ident,$decode:ident,$extkey:ident,$extdec:ident) => {
        unsafe extern "Rust" {
            fn $extkey(db: &[u64; 27], key: &$key) -> Vec<u8>;
            fn $extdec(data: &[u8]) -> Result<$value, Error>;
        }
        #[inline(never)]
        unsafe fn $keyfn(db: &[u64; 27], key: &$key) -> Vec<u8> {
            $extkey(db, key)
        }
        #[inline(never)]
        unsafe fn $decode(data: &[u8]) -> Result<$value, Error> {
            $extdec(data)
        }
        #[inline(never)]
        unsafe fn $read(db: &[u64; 27], key: $key) -> Read<$value> {
            let database = &*(db[3] as *const Db);
            #[inline]
            unsafe fn full_key(db: &[u64; 27], key: &$key) -> Vec<u8> {
                [$keyfn(db, key), Vec::new()].concat()
            }
            #[inline]
            unsafe fn pinned(d: &Db, k: Vec<u8>) -> Result<Maybe, String> { get_pinned(d.handle, k) }
            let res = pinned(database, full_key(db, &key)).map_err(Error::Owned3)?;
            if res.tag == 1 {
                let v = res.ptr.assume_init();
                $decode(v.as_slice()).map(Some)
            } else { Ok(None) }
        }
    };
}
table!(Key,Slot,slot_read,slot_key,slot_decode,ext_sk,ext_sd);
table!(Address,Account,account_read,acct_key,acct_decode,ext_ak,ext_ad);
table!(Hash,Code,code_read,code_key,code_decode,ext_ck,ext_cd);
