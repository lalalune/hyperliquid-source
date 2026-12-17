#![forbid(unsafe_code)]
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

struct LtHashes {
    accounts_hash: LtHash,
    contracts_hash: LtHash,
    storage_hash: LtHash,
}

struct LtHash {
    n_elements: u64,
    n_bytes: u64,
    hash: RawHash,
}

struct RawHash([u8; 2048]);
impl serde::Serialize for RawHash {
    fn serialize<S: serde::Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        out.serialize_bytes(&self.0)
    }
}

impl serde::Serialize for LtHashes {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut record = out.serialize_struct("LtHashes", 3)?;
        record.serialize_field("accounts_hash", &self.accounts_hash)?;
        record.serialize_field("contracts_hash", &self.contracts_hash)?;
        record.serialize_field("storage_hash", &self.storage_hash)?;
        record.end()
    }
}

impl serde::Serialize for LtHash {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut record = out.serialize_struct("LtHash", 3)?;
        record.serialize_field("n_elements", &self.n_elements)?;
        record.serialize_field("n_bytes", &self.n_bytes)?;
        record.serialize_field("hash", &self.hash)?;
        record.end()
    }
}

struct Direct(LtHash);
impl serde::Serialize for Direct {
    fn serialize<S: serde::Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        let encode: fn(&LtHash, S) -> Result<S::Ok, S::Error> =
            <LtHash as serde::Serialize>::serialize;
        black_box(encode)(&self.0, out)
    }
}
fn main() {
    #[cfg(not(internal_only))]
    black_box(fu::write_value::<Direct> as fn(&Direct, &str) -> anyhow::Result<()>);

    let save = black_box(fu::write_value::<LtHashes> as fn(&LtHashes, &str) -> anyhow::Result<()>);
    black_box(save);
}
