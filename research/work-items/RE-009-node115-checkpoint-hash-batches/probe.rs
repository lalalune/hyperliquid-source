#![forbid(unsafe_code)]
use node115_checkpoint_hash::rebuild;
use node115_db::{db_home::DbHome, rocks_db::RocksDbShard::EvmState};
use node115_rocksdb_checkpoint::{checkpoint_evm, open_all};
use rocksdb::{DB, Direction, IteratorMode, Options};
use std::{fs, path::PathBuf};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn bin(v: &[u8]) -> Vec<u8> {
    let mut raw = vec![0xc4, u8::try_from(v.len()).unwrap()];
    raw.extend(v);
    raw
}

// Independent implementation for the fixture only. Construct the preimages
// from input fragments and use the published BLAKE3 implementation.
fn reference(rows: &[Vec<u8>]) -> [u8; 2048] {
    let mut sum = [0u8; 2048];
    for row in rows {
        let mut element = [0; 2048];
        blake3::Hasher::new()
            .update(row)
            .finalize_xof()
            .fill(&mut element);
        for i in (0..2048).step_by(2) {
            let a = u16::from_be_bytes([sum[i], sum[i + 1]]);
            let b = u16::from_be_bytes([element[i], element[i + 1]]);
            sum[i..i + 2].copy_from_slice(&a.wrapping_add(b).to_be_bytes());
        }
    }
    sum
}

fn main() {
    let root = PathBuf::from(std::env::args_os().nth(1).unwrap());
    fs::create_dir(&root).unwrap();
    let live = DbHome::new(&root.join("live")).unwrap();
    fs::create_dir(live.root()).unwrap();
    let dest = DbHome::new(&root.join("snapshots")).unwrap();
    let dbs = open_all(&live);
    let db = &dbs[&EvmState];
    let mut accounts = Vec::new();
    let mut contracts = Vec::new();
    let mut storage = Vec::new();
    for i in 0..3u8 {
        let address: Vec<_> = (0..20).map(|j| i * 32 + j).collect();
        let balance: Vec<_> = (32..64).map(|j| i + j).collect();
        let code_hash: Vec<_> = (64..96).map(|j| i + j).collect();
        let slot: Vec<_> = (96..128).map(|j| i + j).collect();
        let word: Vec<_> = (128..160).map(|j| i + j).collect();
        let nonce = 0x0123456789abcdefu64 + i as u64;
        let raw = [
            b"\x83\xa1c".to_vec(),
            bin(&code_hash),
            b"\xa1b".to_vec(),
            bin(&balance),
            b"\xa1n\xcf".to_vec(),
            nonce.to_be_bytes().to_vec(),
        ]
        .concat();
        db.put([b"Ea".as_slice(), &address].concat(), raw).unwrap();
        accounts.push(
            [
                address.as_slice(),
                &balance,
                &nonce.to_be_bytes(),
                &code_hash,
            ]
            .concat(),
        );
        let code = match i {
            0 => vec![],
            1 => vec![0x7f, 0x55], // truncated PUSH32 causes internal analysis padding
            _ => [b"\xef\x01\x00".as_slice(), &address].concat(),
        };
        db.put([b"Ec".as_slice(), &code_hash].concat(), bin(&code))
            .unwrap();
        contracts.push([code_hash.as_slice(), &code].concat());
        db.put([b"Es".as_slice(), &address, &slot].concat(), bin(&word))
            .unwrap();
        storage.push([address.as_slice(), &slot, &word].concat());
    }
    for (prefix, width) in [(b"Ea", 20), (b"Ec", 32), (b"Es", 52)] {
        for size in [width - 1, width, width + 1] {
            db.put([prefix.as_slice(), &vec![11; size]].concat(), [0xc1])
                .unwrap();
        }
    }
    db.put([b"Ec".as_slice(), &[65; 32]].concat(), bin(&[0xef, 1, 0]))
        .unwrap();
    db.put([b"Es".as_slice(), &[1; 51]].concat(), bin(&[3; 32]))
        .unwrap();
    let snapshot = checkpoint_evm(&dbs, &dest, 115, |_| {}).unwrap();
    snapshot.marker.unwrap().unwrap();
    let path = snapshot.directory.join(EvmState.dir_name());
    let snapshot_db = DB::open_for_read_only(&Options::default(), &path, false).unwrap();
    let scan = |db: &DB| {
        rebuild(|prefix| db.iterator(IteratorMode::From(prefix, Direction::Forward))).unwrap()
    };
    let hashes = scan(&snapshot_db);
    assert_eq!(hashes, scan(db));
    for (name, hash, rows) in [
        ("Ea", &hashes.accounts_hash, &accounts),
        ("Ec", &hashes.contracts_hash, &contracts),
        ("Es", &hashes.storage_hash, &storage),
    ] {
        assert_eq!(hash.hash, reference(rows), "{name}");
        assert_eq!(hash.n_elements, 3);
        assert_eq!(
            hash.n_bytes,
            rows.iter().map(|r| r.len() as u64).sum::<u64>()
        );
        assert_eq!(hash.checksum(), *blake3::hash(&hash.hash).as_bytes());
        println!(
            "{name} {} rows, {} bytes, {}",
            hash.n_elements,
            hash.n_bytes,
            blake3::hash(&hash.hash)
        );
    }
    let mut sidecar = Vec::new();
    hashes
        .write_native_checkpoint_sidecar(&mut sidecar)
        .unwrap();
    fs::write(dest.lt_hashes_path(115), &sidecar).unwrap();
    assert_eq!(
        fs::read(snapshot.directory.join("lt_hashes.json")).unwrap(),
        sidecar
    );
    db.put([b"Es".as_slice(), &[255; 52]].concat(), bin(&[255; 32]))
        .unwrap();
    let changed = scan(db);
    assert_ne!(changed.storage_hash, hashes.storage_hash);
    assert_eq!(changed.accounts_hash, hashes.accounts_hash);
    assert_eq!(changed.contracts_hash, hashes.contracts_hash);
    assert_eq!(scan(&snapshot_db), hashes);
    println!(
        "Sidecar {} bytes. Snapshot isolated from a later Es update.",
        sidecar.len()
    );
}
