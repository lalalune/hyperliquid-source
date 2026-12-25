use super::*;
use node_runtime::{
    NodeError,
    net_utils::EvmKvsMsg::{Batch, Done},
};
use std::path::PathBuf;

struct Tree(PathBuf);
impl Tree {
    fn make() -> (Self, EvmCheckpointHome) {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(format!("receipt-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let home = EvmCheckpointHome(dir.to_str().unwrap().to_owned());
        (Self(dir), home)
    }
}
impl Drop for Tree {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn row(k: &[u8], v: &[u8]) -> (ByteVec, ByteVec) {
    (ByteVec(k.to_vec()), ByteVec(v.to_vec()))
}

#[test]
fn published_native_rows() {
    let (_tree, home) = Tree::make();
    let h = u64::MAX;
    let mut store = NativeReceipt::new(&home, h);
    let dir = PathBuf::from(home.directory(h));
    let db_path = dir.join("EvmState");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("stale"), b"old").unwrap();
    let mut pages = [
        Batch(vec![
            row(b"", b""),
            row(b"\0\xff", b"old"),
            row(b"\0\xff", b"mid"),
        ]),
        Batch(vec![
            row(b"\0\xff", b"\xff"),
            row(b"x", b"1"),
            row(b"x", b"2"),
        ]),
        Done,
    ]
    .into_iter();
    let total = home
        .receive_from(
            h,
            |limit| {
                assert_eq!(limit, 4_000_000);
                assert!(!dir.join("CHECKPOINT_COMPLETE_EVMSTATE").exists());
                Ok(pages.next().unwrap())
            },
            &mut store,
        )
        .unwrap();
    assert_eq!(total, 209);
    assert!(!dir.join("stale").exists());
    assert_eq!(
        fs::read(dir.join("CHECKPOINT_COMPLETE_EVMSTATE")).unwrap(),
        Vec::<u8>::new()
    );
    let files: Vec<_> = fs::read_dir(&db_path)
        .unwrap()
        .map(|x| x.unwrap().path())
        .collect();
    assert!(
        files
            .iter()
            .any(|p| p.extension().is_some_and(|s| s == "sst"))
    );
    let opts = fs::read_to_string(
        files
            .iter()
            .filter(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("OPTIONS-")
            })
            .max()
            .unwrap(),
    )
    .unwrap();
    for setting in [
        "disable_auto_compactions=true",
        "num_levels=2",
        "level0_stop_writes_trigger=1073741824",
        "target_file_size_base=268435456",
        "max_write_buffer_number=6",
    ] {
        assert!(opts.lines().any(|l| l.trim() == setting), "{setting}");
    }
    let db = DB::open_for_read_only(&Options::default(), &db_path, false).unwrap();
    let rows: Vec<_> = db
        .iterator(rocksdb::IteratorMode::Start)
        .map(|r| {
            let (k, v) = r.unwrap();
            (k.to_vec(), v.to_vec())
        })
        .collect();
    assert_eq!(
        rows,
        vec![
            (vec![], vec![]),
            (vec![0, 255], vec![255]),
            (vec![120], vec![50])
        ]
    );
    println!("height={h} charge={total} marker=empty sst=yes bulk_options=5 reopened={rows:?}");
}

#[test]
fn rejected_second_page() {
    let (_tree, home) = Tree::make();
    let mut store = NativeReceipt::new(&home, 0);
    let other = home.directory(1);
    fs::create_dir_all(&other).unwrap();
    fs::write(format!("{other}/keep"), b"safe").unwrap();
    assert!(store.remove_dir(&other).is_err());
    for malformed in [true, false] {
        let mut calls = 0;
        let result = home.receive_from(
            0,
            |_| {
                calls += 1;
                match calls {
                    1 => Ok(Batch(vec![row(b"k", b"v")])),
                    2 if malformed => Ok(Batch(vec![])),
                    2 => Err("truncated page".into()),
                    _ => panic!("read after error"),
                }
            },
            &mut store,
        );
        let Err(NodeError::EvmKvsRead(reason)) = result else {
            panic!("wrong outcome")
        };
        assert_eq!(
            reason,
            if malformed {
                "empty kv batch"
            } else {
                "truncated page"
            }
        );
        assert!(!Path::new(&home.directory(0)).exists());
        assert_eq!(fs::read(format!("{other}/keep")).unwrap(), b"safe");
        println!("height=0 page={calls} error={reason:?} removed=yes sibling=intact");
    }
}

#[test]
fn done_marker_modes() {
    let (_tree, home) = Tree::make();
    let mut store = NativeReceipt::new(&home, 7);
    let marker = PathBuf::from(home.directory(7)).join("CHECKPOINT_COMPLETE_EVMSTATE");
    for blocked in [false, true] {
        let total = home
            .receive_from(
                7,
                |_| {
                    if blocked {
                        fs::create_dir(&marker).unwrap();
                    } else {
                        fs::write(&marker, b"existing").unwrap();
                    }
                    Ok(Done)
                },
                &mut store,
            )
            .unwrap();
        assert_eq!(total, 0);
        if blocked {
            assert!(marker.is_dir());
        } else {
            assert_eq!(fs::read(&marker).unwrap(), b"existing");
        }
        println!("Done charge={total} marker_blocked={blocked} existing_entry_preserved=yes");
    }
}

#[test]
fn broken_current() {
    let (_tree, home) = Tree::make();
    let mut store = NativeReceipt::new(&home, 9);
    let path = format!("{}/EvmState", home.directory(9));
    drop(store.open_evm(&path).unwrap());
    fs::write(format!("{path}/CURRENT"), b"MANIFEST-999999\n").unwrap();
    assert!(store.open_evm(&path).is_err());
    assert!(
        !Path::new(&format!(
            "{}/CHECKPOINT_COMPLETE_EVMSTATE",
            home.directory(9)
        ))
        .exists()
    );
    println!("broken CURRENT rejected on native open");
}
