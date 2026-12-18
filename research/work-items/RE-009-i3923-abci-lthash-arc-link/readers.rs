mod builders {
    use super::*;
    trait EncodedKey {
        fn to_bytes(&self) -> Vec<u8>;
    }
    impl EncodedKey for Hash {
        fn to_bytes(&self) -> Vec<u8> {
            self.to_vec()
        }
    }
    impl EncodedKey for Address {
        fn to_bytes(&self) -> Vec<u8> {
            self.to_vec()
        }
    }
    impl EncodedKey for Key {
        fn to_bytes(&self) -> Vec<u8> {
            let mut out = [0; 52];
            out[..20].copy_from_slice(&self[4..].as_bytes()[..20]);
            for (chunk, limb) in out[20..].chunks_exact_mut(8).zip(self[..4].iter().rev()) {
                chunk.copy_from_slice(&limb.to_be_bytes());
            }
            out.to_vec()
        }
    }
    #[repr(C)]
    struct Db {
        head: [usize; 8],
        handle: *mut u8,
    }

    #[repr(C)]
    struct Maybe {
        tag: u32,
        ptr: std::mem::MaybeUninit<Pin>,
    }
    struct Pin(*mut u8);
    unsafe extern "C" {
        fn rocksdb_pinnableslice_destroy(ptr: *mut u8);
        fn rocksdb_pinnableslice_value(ptr: *mut u8, size: *mut usize) -> *const u8;
    }
    impl Drop for Pin {
        fn drop(&mut self) {
            unsafe {
                rocksdb_pinnableslice_destroy(self.0);
            }
        }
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
        ($key:ty,$value:ty,$read:ident,$keyfn:ident,$decode:ident,$extdec:ident) => {
            unsafe extern "Rust" {
                fn $extdec(data: &[u8]) -> Result<$value, Error>;
            }
            #[inline(never)]
            unsafe fn $decode(data: &[u8]) -> Result<$value, Error> {
                $extdec(data)
            }
            #[inline(never)]
            pub(super) unsafe fn $read(db: &[u64; 27], key: $key) -> Read<$value> {
                let database = &*(db[3] as *const Db);
                #[inline]
                unsafe fn full_key(db: &[u64; 27], key: &$key) -> Vec<u8> {
                    [$keyfn(db, key), Vec::new()].concat()
                }
                #[inline]
                unsafe fn pinned(d: &Db, k: Vec<u8>) -> Result<Maybe, String> {
                    get_pinned(d.handle, k)
                }
                let res = pinned(database, full_key(db, &key)).map_err(Error::Owned3)?;
                if res.tag == 1 {
                    let v = res.ptr.assume_init();
                    $decode(v.as_slice()).map(Some)
                } else {
                    Ok(None)
                }
            }
        };
    }
    table!(Key, Slot, slot_read, slot_key, slot_decode, ext_sd);
    table!(
        Address,
        Account,
        account_read,
        acct_key,
        acct_decode,
        ext_ad
    );
    table!(Hash, Code, code_read, code_key, code_decode, ext_cd);

    macro_rules! mk {
        ($keyfn:ident,$key:ty) => {
            #[inline(never)]
            pub(super) unsafe fn $keyfn(db: &[u64; 27], key: &$key) -> Vec<u8> {
                let prefix = &*db.as_ptr().cast::<Vec<u8>>();
                [prefix.clone(), key.to_bytes()].concat()
            }
        };
    }
    mk!(slot_key, Key);
    mk!(acct_key, Address);
    mk!(code_key, Hash);
    struct Batch(*mut u8);
    unsafe extern "C" {
        fn rocksdb_writebatch_create() -> *mut u8;
        fn rocksdb_writebatch_delete(batch: *mut u8, key: *const u8, len: usize);
        fn rocksdb_writebatch_count(batch: *mut u8) -> i32;
        fn rocksdb_writebatch_destroy(batch: *mut u8);
    }
    impl Drop for Batch {
        fn drop(&mut self) {
            unsafe {
                rocksdb_writebatch_destroy(self.0);
            }
        }
    }
    impl Batch {
        unsafe fn delete(&mut self, key: Vec<u8>) {
            rocksdb_writebatch_delete(self.0, key.as_ptr(), key.len())
        }
        unsafe fn flush(self, t: &Table) {
            let db = &*(t.db[3] as *const Db);
            if let Err(message) = write_batch(db.handle, self) {
                drop(message);
            }
        }
    }
    unsafe extern "Rust" {
        fn ext_write_batch(db: *mut u8, b: Batch) -> Result<(), String>;
    }
    #[inline(never)]
    unsafe fn write_batch(db: *mut u8, b: Batch) -> Result<(), String> {
        ext_write_batch(db, b)
    }
    #[inline(never)]
    pub(super) unsafe fn erase_account(t: &mut Table, k: &Address) {
        let mut b = Batch(rocksdb_writebatch_create());
        let key: Address = std::array::from_fn(|i| k[i]);
        #[inline]
        unsafe fn full_key(db: &[u64; 27], k: &Address) -> Vec<u8> {
            [acct_key(db, k), Vec::new()].concat()
        }
        b.delete(full_key(&t.db, &key));
        if rocksdb_writebatch_count(b.0) != 0 {
            b.flush(t);
        }
    }
    #[inline(never)]
    pub(super) unsafe fn erase_slot(t: &mut Table, k: &Key) {
        let mut b = Batch(rocksdb_writebatch_create());
        #[inline]
        unsafe fn full_key(db: &[u64; 27], k: &Key) -> Vec<u8> {
            [slot_key(db, k), Vec::new()].concat()
        }
        b.delete(full_key(&t.db, k));
        if rocksdb_writebatch_count(b.0) != 0 {
            b.flush(t);
        }
    }
}
use builders::*;
