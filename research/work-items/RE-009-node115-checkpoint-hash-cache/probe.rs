#![forbid(unsafe_code)]
use node115_checkpoint_hash::{
    cache::{decode, encode, load_or_rebuild},
    rebuild,
};
use node115_db::{db_home::DbHome, rocks_db::RocksDbShard::EvmState};
use node115_rocksdb_checkpoint::{checkpoint_evm, open_all};
use rocksdb::{DB, Direction, IteratorMode, Options};
use std::{fs, io, path::PathBuf};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let root = PathBuf::from(std::env::args_os().nth(1).unwrap());
    fs::create_dir(&root).unwrap();
    let live = DbHome::new(&root.join("live")).unwrap();
    fs::create_dir(live.root()).unwrap();
    let dest = DbHome::new(&root.join("snapshots")).unwrap();
    let dbs = open_all(&live);
    let db = &dbs[&EvmState];
    for (key, value) in [
        ([b"Ea".as_slice(), &[1; 20]].concat(), vec![0x80]),
        ([b"Ec".as_slice(), &[2; 32]].concat(), vec![0xc4, 1, 0x60]),
        (
            [b"Es".as_slice(), &[3; 52]].concat(),
            [vec![0xc4, 32], vec![4; 32]].concat(),
        ),
    ] {
        db.put(key, value).unwrap();
    }
    let snap = checkpoint_evm(&dbs, &dest, 115, |_| {}).unwrap();
    snap.marker.unwrap().unwrap();
    let view = DB::open_for_read_only(
        &Options::default(),
        snap.directory.join(EvmState.dir_name()),
        false,
    )
    .unwrap();
    let path = dest.lt_hashes_path(115);
    assert!(!path.exists());
    let run = |case: &str, cold: bool, writable: bool| {
        let mut seeks = Vec::new();
        let mut saves = 0;
        let input = fs::read(&path);
        let (selected, written) = load_or_rebuild(
            input.as_deref().map_err(|e| io::Error::from(e.kind())),
            || {
                rebuild(|prefix| {
                    seeks.push(*prefix);
                    view.iterator(IteratorMode::From(prefix, Direction::Forward))
                })
            },
            |bytes| {
                saves += 1;
                if writable {
                    fs::write(&path, bytes)
                } else {
                    Err(io::ErrorKind::PermissionDenied.into())
                }
            },
        )
        .unwrap();
        if cold {
            assert_eq!(seeks, [*b"Ea", *b"Ec", *b"Es"])
        } else {
            assert!(seeks.is_empty())
        }
        assert_eq!(saves, 1);
        if writable {
            written.unwrap();
            assert_eq!(selected, decode(&fs::read(&path).unwrap()).unwrap());
        } else {
            assert_eq!(written.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        }
        println!(
            "{case}: {} seeks, {saves} save attempt, persisted={writable}",
            seeks.len()
        );
        selected
    };
    let hashes = run("missing", true, true);
    assert_eq!(
        (
            hashes.accounts_hash.n_bytes,
            hashes.contracts_hash.n_bytes,
            hashes.storage_hash.n_bytes
        ),
        (92, 33, 84)
    );
    let valid = fs::read(&path).unwrap();
    assert_eq!(run("warm", false, true), hashes);
    let mut stale = hashes.clone();
    stale.accounts_hash.n_elements = 900;
    stale.contracts_hash.hash[15] ^= 1;
    stale.storage_hash.n_bytes = 0;
    let mut bytes = Vec::new();
    stale.write_native_checkpoint_sidecar(&mut bytes).unwrap();
    bytes.extend_from_slice(b"\r\n");
    fs::write(&path, &bytes).unwrap();
    assert_eq!(run("stale but valid", false, true), stale);
    assert_eq!(fs::read(&path).unwrap(), encode(&stale).unwrap());
    let invalid = String::from_utf8(bytes)
        .unwrap()
        .replace("storage_hash", "unknown_hash");
    fs::write(&path, &invalid).unwrap();
    assert_eq!(run("one field missing, write denied", true, false), hashes);
    assert_eq!(fs::read_to_string(&path).unwrap(), invalid);
    assert_eq!(run("one field missing", true, true), hashes);
    assert_eq!(fs::read(&path).unwrap(), valid);
    fs::write(&path, [valid.as_slice(), b"!"].concat()).unwrap();
    assert_eq!(run("trailing garbage", true, true), hashes);
    assert_eq!(run("valid, write denied", false, false), hashes);
    println!(
        "Restored {} canonical bytes, Ea/Ec/Es sizes 92/33/84.",
        valid.len()
    );
}
