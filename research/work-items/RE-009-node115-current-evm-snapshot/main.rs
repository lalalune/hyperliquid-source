#![forbid(unsafe_code)]
include!("probe.rs");
use node115_rocksdb_checkpoint::OwnedHome;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn read_version(path: &Path) -> Vec<u8> {
    let view = rocksdb::DB::open_for_read_only(
        &rocksdb::Options::default(),
        path.join(EvmState.dir_name()),
        false,
    )
    .unwrap();
    view.get(b"version").unwrap().unwrap()
}

fn main() {
    use node115_checkpoint_hash::rebuild;
    use rocksdb::{Direction, IteratorMode};
    use std::mem::offset_of;
    assert_eq!(
        [
            offset_of!(Current, accounts),
            offset_of!(Current, contracts),
            offset_of!(Current, storage),
            offset_of!(Current, hub)
        ],
        [0, 0x908, 0x1210, 0x1b18]
    );
    assert_eq!(size_of::<Current>(), 0x1b20);
    assert_eq!(offset_of!(Hashed, hash), 0xf8);
    assert_eq!(offset_of!(LtHash, hash), 0);
    assert_eq!(size_of::<LtHash>(), 0x810);
    let root = std::env::args().nth(1).unwrap();
    let hub = OwnedHome::<true>::new(root.clone()).into_hub(None);
    let db = &hub.dbs[&EvmState];
    db.put(b"version", b"first").unwrap();
    db.put([b"Ea".as_slice(), &[1; 20]].concat(), [0x80])
        .unwrap();
    db.put([b"Ec".as_slice(), &[2; 32]].concat(), [0xc4, 1, 0x60])
        .unwrap();
    db.put(
        [b"Es".as_slice(), &[3; 52]].concat(),
        [vec![0xc4, 32], vec![4; 32]].concat(),
    )
    .unwrap();
    let scan =
        || rebuild(|prefix| db.iterator(IteratorMode::From(prefix, Direction::Forward))).unwrap();
    let initial = scan();
    let mut current = Current::new(hub.clone(), initial.clone());
    let table = |t: &Table| {
        assert!(Arc::ptr_eq(&t.db, db));
        assert_eq!(t.prefix, t.kind.prefix_bytes());
    };
    for hashed in [&current.accounts, &current.contracts, &current.storage] {
        table(&hashed.route.table);
        assert_eq!(checksum(&hashed.hash).as_bytes(), &hashed.hash.checksum());
        let mut changed = hashed.hash.clone();
        changed.n_elements = u64::MAX;
        changed.n_bytes = u64::MAX;
        assert_eq!(checksum(&hashed.hash), checksum(&changed));
        changed.hash[2047] ^= 1;
        assert_ne!(checksum(&hashed.hash), checksum(&changed));
    }
    assert!(write(&initial, &root).is_err());
    let save = std::hint::black_box(Current::save as fn(&Current, u64, Option<&str>) -> String);
    let height = std::hint::black_box(115);
    let dir = save(&current, height, None);
    assert_eq!(dir, format!("{root}/checkpoint/115"));
    let path = Path::new(&dir);
    let sidecar = path.join("lt_hashes.json");
    let marker = EvmState.checkpoint_complete_marker_path(path);
    assert!(marker.is_file());
    assert_eq!(read_version(path), b"first");
    assert_eq!(
        cache::decode(&fs::read(&sidecar).unwrap()).unwrap(),
        initial
    );
    println!(
        "Three payload checksums and counter controls passed. Height 115 created with marker and matching sidecar."
    );

    db.put(b"version", b"second").unwrap();
    db.put([b"Ea".as_slice(), &[5; 20]].concat(), [0x80])
        .unwrap();
    current.accounts.hash = scan().accounts_hash;
    let updated = current.records();
    assert_ne!(initial, updated);
    fs::write(&sidecar, b"malformed").unwrap();
    assert_eq!(save(&current, height, None), dir);
    assert_eq!(read_version(path), b"first");
    assert_eq!(
        cache::decode(&fs::read(&sidecar).unwrap()).unwrap(),
        updated
    );
    fs::write(&marker, b"retained").unwrap();
    assert_eq!(save(&current, 0, Some(&dir)), dir);
    assert_eq!(read_version(path), b"second");
    assert_eq!(fs::read(&marker).unwrap(), b"retained");
    assert_eq!(
        fs::read(&sidecar).unwrap(),
        cache::encode(&updated).unwrap()
    );
    println!(
        "Completed height kept the old shard and refreshed JSON. Explicit destination replaced the shard and kept the marker."
    );

    fs::remove_file(&sidecar).unwrap();
    fs::create_dir(&sidecar).unwrap();
    assert_eq!(save(&current, height, None), dir);
    assert!(sidecar.is_dir());
    let separate = format!("{root}/separate");
    let side = Path::new(&separate).join("lt_hashes.json");
    fs::create_dir_all(EvmState.checkpoint_complete_marker_path(Path::new(&separate))).unwrap();
    assert_eq!(save(&current, u64::MAX, Some(&separate)), separate);
    assert_eq!(read_version(Path::new(&separate)), b"second");
    assert_eq!(cache::decode(&fs::read(side).unwrap()).unwrap(), updated);
    assert!(
        matches!(checkpoint_evm_at(&hub.dbs,Path::new(&root)),Err(e) if e.kind()==std::io::ErrorKind::InvalidInput)
    );
    assert_eq!(db.get(b"version").unwrap().unwrap(), b"second");
    let invalid = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        direct(&hub, &separate, RocksDbShard::Rpc)
    }));
    assert!(invalid.is_err());
    println!(
        "Sidecar and marker failures remained independent. Offline live-home guard and wrong-shard control passed."
    );
}
