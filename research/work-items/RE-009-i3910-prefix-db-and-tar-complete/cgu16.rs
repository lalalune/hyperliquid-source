#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: jem_shim::JemallocAbi = jem_shim::JemallocAbi;

use ext::fu_touch;
use std::fmt;
use std::hint::black_box;
use std::sync::Arc;

pub struct OwnedDbDir(pub String);
impl fmt::Display for OwnedDbDir {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

static TAR_COMPLETE: &str = "TAR_COMPLETE";

// Target: 0x4468b70..0x4468c17 (167 B) — db/src/db_home.rs `write_tar_complete`
#[inline(never)]
pub fn write_tar_complete(dir: &OwnedDbDir) {
    let _ = fu_touch(&format!("{}/{}", *dir, TAR_COMPLETE));
}

pub struct RocksDb {
    pub pad: [u64; 6],
    pub handle: usize,
}
impl Drop for RocksDb {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("rdb");
        }
        black_box(self.handle);
    }
}

#[repr(C)]
pub struct PrefixDb {
    pub prefix: String,
    pub db: Arc<RocksDb>,
}

#[inline(never)]
fn concat_vecs(parts: &[Vec<u8>]) -> Vec<u8> {
    if black_box(false) {
        panic!("pp");
    }
    black_box(parts);
    Vec::new()
}

impl PrefixDb {
    // Targets: 0x3d47ec0..0x3d48019 (345 B) & 0x57c4710..0x57c4869 (345 B)
    #[inline(never)]
    pub fn encode_key_b256(&self, key: [u8; 32]) -> Vec<u8> {
        concat_vecs(&[self.prefix.as_bytes().to_vec(), key.to_vec()])
    }
}

fn main() {
    let f0: fn(&OwnedDbDir) = black_box(write_tar_complete);
    let f1: fn(&PrefixDb, [u8; 32]) -> Vec<u8> = black_box(PrefixDb::encode_key_b256);
    let _ = black_box(concat_vecs(black_box(&[Vec::new()])));
    f0(&black_box(OwnedDbDir(String::new())));
    let pdb = black_box(PrefixDb {
        prefix: String::new(),
        db: Arc::new(RocksDb {
            pad: [0; 6],
            handle: 0,
        }),
    });
    let _ = black_box(f1(&pdb, black_box([0u8; 32])));
}
