#![forbid(unsafe_code)]
use std::{ffi::OsStr, hint::black_box, path::Path};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
#[track_caller]
fn savep<T: serde::Serialize>(value: &T, path: &str) -> anyhow::Result<()> {
    if path == "/dev/null" {
        return Ok(());
    }
    let bytes = if Path::new(path)
        .extension()
        .is_some_and(|s| s.eq_ignore_ascii_case(OsStr::new("rmp")))
    {
        rmp_serde::to_vec_named(value).map_err(|e| anyhow::anyhow!("savep {path}: {e}"))?
    } else {
        serde_json::to_vec_pretty(value).map_err(|e| anyhow::anyhow!("savep {path}: {e}"))?
    };
    hub_ownership::ensure_dirs(path)?;
    save_height::write_file(&bytes, path)
}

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

fn main() {
    use std::{fs, path::PathBuf};
    // Exercise the static and dynamic arms of the helper emitted by the
    // pinned anyhow macro. This probe uses its internal, version-specific ABI.
    let error =
        black_box(anyhow::__private::format_err as fn(std::fmt::Arguments<'_>) -> anyhow::Error);
    let fixed = error(format_args!("savep"));
    assert_eq!(fixed.downcast_ref::<&str>(), Some(&"savep"));
    let value = black_box(123u64);
    let dynamic = error(format_args!("savep {value}"));
    assert_eq!(dynamic.downcast_ref::<String>().unwrap(), "savep 123");
    let height = black_box(savep::<u64> as fn(&u64, &str) -> anyhow::Result<()>);
    let sidecar = black_box(savep::<LtHashes> as fn(&LtHashes, &str) -> anyhow::Result<()>);
    let base = PathBuf::from(std::env::args_os().nth(1).unwrap());
    fs::create_dir(&base)
        .map_err(|e| anyhow::anyhow!("create fixture directory {}: {e}", base.display()))
        .unwrap();
    let file = |name: &str| base.join(name).to_str().unwrap().to_owned();
    for n in [
        0u64,
        1,
        9,
        10,
        99,
        100,
        127,
        128,
        255,
        256,
        9999,
        10000,
        65535,
        65536,
        4294967295,
        4294967296,
        1 << 63,
        u64::MAX,
    ] {
        let leaf = file(&format!("{n}/cp_checkpoint_height"));
        height(&n, &leaf).unwrap();
        assert_eq!(fs::read(&leaf).unwrap(), serde_json::to_vec(&n).unwrap());
        height(&n, &file(&format!("{n}/value.RmP"))).unwrap();
    }
    let input = |n_elements, n_bytes, octet| LtHash {
        n_elements,
        n_bytes,
        hash: RawHash([octet; 2048]),
    };
    let hashes = LtHashes {
        accounts_hash: input(127, 128, 0),
        contracts_hash: input(65535, 65536, 127),
        storage_hash: input(4294967296, u64::MAX, 255),
    };
    for leaf in [
        "lt_hashes.json",
        "named.rmp",
        ".rmp",
        "name.rmp.",
        "other.rmp.json",
    ] {
        sidecar(&hashes, &file(leaf)).unwrap();
    }
    // The sentinel is checked before parent preparation or writing.
    height(&0, "/dev/null").unwrap();
    sidecar(&hashes, "/dev/null").unwrap();
    let blocked = file("blocked");
    fs::write(&blocked, b"file").unwrap();
    assert!(height(&123, &file("blocked/height")).is_err());
    assert!(sidecar(&hashes, &file("blocked/lt_hashes.json")).is_err());
    assert!(height(&1, base.to_str().unwrap()).is_err());
    println!(
        "checked 18 heights, 5 hash files, two sentinel returns, two parent errors and a publication error"
    );
}
