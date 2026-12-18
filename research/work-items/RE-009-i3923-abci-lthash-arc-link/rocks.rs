mod builders {
    use super::*;
    pub(super) fn get(
        db: &rocksdb::DB,
        k: Vec<u8>,
    ) -> Result<Option<rocksdb::DBPinnableSlice<'_>>, rocksdb::Error> {
        db.get_pinned(k)
    }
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
        head: [usize; 2],
        handle: rocksdb::DB,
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
                let value = database
                    .handle
                    .get_pinned(full_key(db, &key))
                    .map_err(|e| Error::Owned3(e.into_string()))?;
                if let Some(v) = value {
                    $decode(v.as_ref()).map(Some)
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
    pub(super) fn write(db: &rocksdb::DB, batch: rocksdb::WriteBatch) -> bool {
        db.write(batch).is_ok()
    }
    #[inline(always)]
    unsafe fn flush(b: rocksdb::WriteBatch, t: &Table) {
        if !b.is_empty() {
            let db = &*(t.db[3] as *const Db);
            if let Err(e) = db.handle.write(b) {
                drop(e.into_string());
            }
        }
    }
    #[inline(never)]
    pub(super) unsafe fn erase_account(t: &mut Table, k: &Address) {
        let mut b = rocksdb::WriteBatch::default();
        let key: Address = std::array::from_fn(|i| k[i]);
        #[inline]
        unsafe fn full_key(db: &[u64; 27], k: &Address) -> Vec<u8> {
            [acct_key(db, k), Vec::new()].concat()
        }
        b.delete(full_key(&t.db, &key));
        flush(b, t);
    }
    #[inline(never)]
    pub(super) unsafe fn erase_slot(t: &mut Table, k: &Key) {
        let mut b = rocksdb::WriteBatch::default();
        #[inline]
        unsafe fn full_key(db: &[u64; 27], k: &Key) -> Vec<u8> {
            [slot_key(db, k), Vec::new()].concat()
        }
        b.delete(full_key(&t.db, k));
        flush(b, t);
    }
}
use builders::*;
