#![forbid(unsafe_code)]
use node115_checkpoint_hash::{
    cache::{decode, load_or_rebuild},
    rebuild,
};
use node115_db::{
    db_home::{CheckpointCandidate, CheckpointMode, DbHome},
    rocks_db::RocksDbShard::EvmState,
};
use node115_rocksdb_checkpoint::{OwnedHome, checkpoint_evm, open_all};
use rocksdb::{Direction, IteratorMode};
use std::{
    fs, io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::Command,
};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn copy(mut cmd: Command) -> io::Result<()> {
    assert_eq!(cmd.get_program(), "cp");
    assert_eq!(cmd.get_args().next().unwrap(), "-al");
    let out = cmd.output()?;
    assert!(out.status.success(), "{:?}", out.stderr);
    Ok(())
}

fn run(root: &Path, mode: CheckpointMode, stale: bool) -> io::Result<()> {
    let dest = DbHome::new(&root.join("restored/")).unwrap();
    let source = DbHome::new(&root.join("selected")).unwrap();
    let seed = DbHome::new(&root.join("seed")).unwrap();
    fs::create_dir_all(seed.root())?;
    let dbs = open_all(&seed);
    let key = [b"Ea".as_slice(), &[17; 20]].concat();
    let db = &dbs[&EvmState];
    db.put(&key, [0x80]).unwrap();
    db.flush().unwrap();
    let snapshot = checkpoint_evm(&dbs, &source, 115, |_| {})?;
    snapshot.marker.unwrap()?;
    drop(dbs);
    let selected = CheckpointCandidate {
        height: 115,
        path: snapshot.directory,
    };
    let hashes = source.lt_hashes_path(115);
    let original = b"{broken";
    fs::write(&hashes, original)?;
    let leaf = selected.path.join("EvmState");
    let table = fs::read_dir(&leaf)?
        .map(Result::unwrap)
        .find(|e| e.path().extension().is_some_and(|ext| ext == "sst"))
        .unwrap()
        .file_name();
    let inode = fs::metadata(leaf.join(&table))?.ino();
    let existing = dest.evm_state_dir();
    if stale {
        fs::create_dir_all(existing.join("old/nested"))?;
        fs::write(existing.join("old/nested/file"), b"old")?;
        fs::create_dir(dest.root().join("Exchange"))?;
        fs::write(dest.root().join("Exchange/keep"), b"sibling")?;
    }
    let mut removals = 0;
    let mut copies = 0;
    let (owner, writes) = OwnedHome::from_checkpoint(
        &dest,
        &selected,
        mode,
        |path| {
            assert_eq!(path, existing);
            assert!(
                path.as_os_str()
                    .as_encoded_bytes()
                    .ends_with(b"restored//EvmState")
            );
            removals += 1;
            if removals == 1 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            fs::remove_dir_all(path)
        },
        |cmd| {
            if copies == 0 {
                assert!(!existing.exists());
            }
            copies += 1;
            copy(cmd)
        },
    )?;
    assert_eq!(removals, if stale { 2 } else { 0 });
    if stale {
        assert_eq!(fs::read(dest.root().join("Exchange/keep"))?, b"sibling");
    }
    writes.height?;
    assert_eq!(fs::read(dest.root().join("cp_checkpoint_height"))?, b"115");
    assert_eq!(fs::metadata(existing.join(&table))?.ino(), inode);
    let mirror = dest.lt_hashes_path(115);
    if mode == CheckpointMode::Checkpoint {
        writes.marker.unwrap()?;
        assert_eq!(copies, 2);
        assert_eq!(
            fs::metadata(
                dest.checkpoint_dir_for_height(115)
                    .join("EvmState")
                    .join(&table)
            )?
            .ino(),
            inode
        );
        assert_eq!(fs::read(&mirror)?, original);
        assert_ne!(fs::metadata(&mirror)?.ino(), fs::metadata(&hashes)?.ino());
    } else {
        assert_eq!(copies, 1);
        assert!(writes.marker.is_none() && !dest.checkpoint_subdir().exists());
    }
    let opened = owner.open(EvmState, None);
    drop(owner);
    assert_eq!(opened.get(key).unwrap().unwrap(), [0x80]);
    let mut seeks = vec![];
    let raw = fs::read(&hashes)?;
    let (selected_hashes, write) = load_or_rebuild(
        Ok(&raw),
        || {
            rebuild(|prefix| {
                seeks.push(*prefix);
                opened.iterator(IteratorMode::From(prefix, Direction::Forward))
            })
        },
        |bytes| fs::write(&hashes, bytes),
    )
    .unwrap();
    write?;
    assert_eq!(seeks, [*b"Ea", *b"Ec", *b"Es"]);
    assert_eq!(selected_hashes.accounts_hash.n_elements, 1);
    assert_eq!(selected_hashes.accounts_hash.n_bytes, 92);
    assert_eq!(decode(&fs::read(&hashes)?).unwrap(), selected_hashes);
    if mode == CheckpointMode::Checkpoint {
        assert_eq!(fs::read(&mirror)?, original);
    }
    assert!(!dest.root().join("lt_hashes.json").exists());
    println!(
        "{mode:?} stale={stale} removals={removals} copies={copies} SST linked, height=115, selected cache rebuilt"
    );
    Ok(())
}

fn terminal_removal(root: &Path) -> io::Result<()> {
    let home = DbHome::new(&root.join("live")).unwrap();
    let selected = CheckpointCandidate {
        height: 0,
        path: root.join("source"),
    };
    fs::create_dir_all(home.evm_state_dir())?;
    fs::create_dir_all(selected.path.join("EvmState"))?;
    let mut attempts = 0;
    let mut reached = false;
    let result = OwnedHome::from_checkpoint(
        &home,
        &selected,
        CheckpointMode::Zero,
        |_| {
            attempts += 1;
            Err(io::ErrorKind::PermissionDenied.into())
        },
        |_| {
            reached = true;
            Err(io::ErrorKind::Interrupted.into())
        },
    );
    assert!(matches!(result,Err(ref e) if e.kind()==io::ErrorKind::Interrupted));
    assert!(reached && !home.root().join("cp_checkpoint_height").exists());
    assert_eq!(attempts, 4);
    let _lease = OwnedHome::<true>::new(home.root().to_str().unwrap().to_owned());
    println!(
        "Four failed removals reached copy, copy failure stopped height write and released the lease"
    );
    Ok(())
}

fn main() -> io::Result<()> {
    let root = PathBuf::from(std::env::args_os().nth(1).unwrap());
    fs::create_dir(&root)?;
    for mode in [CheckpointMode::Zero, CheckpointMode::Checkpoint] {
        for stale in [false, true] {
            run(&root.join(format!("{mode:?}-{stale}")), mode, stale)?;
        }
    }
    terminal_removal(&root.join("failed"))
}
