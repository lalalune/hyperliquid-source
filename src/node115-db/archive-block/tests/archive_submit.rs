#![cfg(feature = "archive-index")]
#![forbid(unsafe_code)]

#[path = "support/admission.rs"]
mod fixture;
#[allow(dead_code)]
mod support;

use alloy_consensus::proofs::calculate_transaction_root;
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{B256, keccak256};
use node115_archive_block::{
    EvmBlockWire,
    checked::SignedTransaction,
    index::{ArchiveIndex, EvmTxLookup},
    wire::{ArchiveRow, TransactionSignedWire},
};
use node115_db::rocks_db::RocksDbShard;
use node115_rocksdb_checkpoint::OwnedHome;
use std::fs;

fn signed(tag: &str) -> TransactionSignedWire {
    let mut pair = vec![0x92, 0x93];
    pair.extend(support::bin(32, 1));
    pair.extend(support::bin(32, 2));
    pair.extend(support::bin(8, 0));
    pair.extend(support::transaction(tag));
    rmp_serde::from_slice(&pair).unwrap()
}

fn event(height: u64, tags: &[&str]) -> (ArchiveRow, B256, Vec<B256>) {
    let mut row = ArchiveRow::decode(&fixture::empty_archive(1)).unwrap();
    let EvmBlockWire::Reth115(block) = &mut row.block;
    let mut envelopes = Vec::new();
    let mut hashes = Vec::new();
    for tag in tags {
        let pair = signed(tag);
        let envelope = SignedTransaction::from(pair.clone());
        hashes.push(keccak256(envelope.encoded_2718()));
        envelopes.push(envelope);
        block.body.transactions.push(pair);
    }
    block.header.header.number = height;
    block.header.header.transactions_root = calculate_transaction_root(&envelopes);
    let hash = block.header.header.hash_slow();
    block.header.hash = hash;
    (row, hash, hashes)
}

#[test]
fn three_tables_survive_reopen_with_duplicate_signed_transactions() {
    let root = std::env::temp_dir().join(format!("write115-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let path = root.join("data").into_os_string().into_string().unwrap();
    let height = 0x123456789abcdef0;
    let (row, hash, hashes) = event(
        height,
        &[
            "Legacy", "Eip2930", "Eip1559", "Eip4844", "Eip7702", "Legacy",
        ],
    );
    assert_eq!(hashes[0], hashes[5]);
    let key = [b"Eb".as_slice(), &height.to_be_bytes()].concat();
    let number = [b"En".as_slice(), hash.as_slice()].concat();
    let mut encoded_height = vec![0xcf];
    encoded_height.extend(height.to_be_bytes());
    for create in [true, false] {
        let hub = OwnedHome::<false>::new(path.clone()).into_hub(Some(0));
        let archive = ArchiveIndex::new(&hub).unwrap();
        let rpc = &hub.dbs[&RocksDbShard::Rpc];
        if create {
            assert!(rpc.get(&key).unwrap().is_none());
            archive.submit(&row);
        }
        // Six transactions, including a duplicate, and two block rows.
        assert_eq!(rpc.latest_sequence_number(), 8);
        assert_eq!(rpc.get(&number).unwrap().unwrap(), encoded_height);
        assert_eq!(archive.block_number(&hash.0), Some(height));
        assert_eq!(archive.transaction(&hash.0), None);
        let value = rpc.get(&key).unwrap().unwrap();
        assert_eq!(value[0], 0x85);
        assert_eq!(ArchiveRow::decode(&value).unwrap(), row);
        let EvmBlockWire::Reth115(checked) = archive.block_reader().block(height).unwrap().block;
        assert_eq!(checked.hash(), hash);
        assert_eq!(checked.body().transactions.len(), 6);
        for (i, digest) in hashes.iter().enumerate().skip(1) {
            let tx = [b"Et".as_slice(), digest.as_slice()].concat();
            let mut pair = vec![0x92];
            pair.extend(&encoded_height);
            pair.push(i as u8);
            assert_eq!(rpc.get(tx).unwrap().unwrap(), pair);
            assert_eq!(
                archive.transaction(&digest.0),
                Some(EvmTxLookup {
                    block_number: height,
                    index: i as u64
                })
            );
            assert_eq!(archive.block_number(&digest.0), None);
        }
        for k in [&number, &key] {
            assert!(hub.dbs[&RocksDbShard::Exchange].get(k).unwrap().is_none());
        }
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn overwrite_does_not_delete_other_keys_and_uses_the_supplied_seal() {
    let root = std::env::temp_dir().join(format!("seal115-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let path = root.join("data").into_os_string().into_string().unwrap();
    let hub = OwnedHome::<false>::new(path).into_hub(Some(0));
    let archive = ArchiveIndex::new(&hub).unwrap();
    let (row, old, hashes) = event(256, &["Eip1559"]);
    archive.submit(&row);
    let (mut row, valid, _) = event(256, &[]);
    let supplied = B256::repeat_byte(0x5a);
    let EvmBlockWire::Reth115(block) = &mut row.block;
    block.header.hash = supplied;
    archive.submit(&row);
    assert_eq!(archive.block_number(&valid.0), None);
    assert_eq!(archive.block_number(&supplied.0), Some(256));
    assert_eq!(archive.block_number(&old.0), Some(256));
    assert_eq!(archive.transaction(&hashes[0].0).unwrap().index, 0);
    let bytes = hub.dbs[&RocksDbShard::Rpc]
        .get(*b"Eb\0\0\0\0\0\0\x01\0")
        .unwrap()
        .unwrap();
    assert_eq!(ArchiveRow::decode(&bytes).unwrap(), row);
    assert!(archive.block_reader().block(256).is_err());
    let EvmBlockWire::Reth115(block) = &mut row.block;
    block.header.hash = valid;
    archive.submit(&row);
    let EvmBlockWire::Reth115(latest) = archive.block_reader().block(256).unwrap().block;
    assert_eq!(latest.hash(), valid);
    assert!(latest.body().transactions.is_empty());
    drop(archive);
    drop(hub);
    fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "linux")]
mod interrupted {
    use super::*;
    use node115_archive_block::transaction::TransactionWire;
    use std::os::unix::process::ExitStatusExt;
    use std::process::Command;

    const CHILD: &str = "NODE115_ARCHIVE_WAL_CHILD";

    fn large_event() -> (ArchiveRow, B256, B256) {
        let (mut row, _, _) = event(256, &["Legacy"]);
        let EvmBlockWire::Reth115(block) = &mut row.block;
        let tx = &mut block.body.transactions[0];
        let TransactionWire::Legacy(legacy) = &mut tx.transaction else {
            unreachable!()
        };
        legacy.input = vec![0x42; 400_000].into();
        let envelope = SignedTransaction::from(tx.clone());
        let tx_hash = keccak256(envelope.encoded_2718());
        block.header.header.transactions_root = calculate_transaction_root(&[envelope]);
        let hash = block.header.header.hash_slow();
        block.header.hash = hash;
        (row, hash, tx_hash)
    }

    #[test]
    fn wal_child() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        let root = std::env::current_dir().unwrap();
        assert!(
            root.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("archive115-")
        );
        let path = root.join("data").into_os_string().into_string().unwrap();
        let hub = OwnedHome::<false>::new(path).into_hub(Some(0));
        let archive = ArchiveIndex::new(&hub).unwrap();
        let (before, _, _) = event(12, &[]);
        archive.submit(&before);
        assert_eq!(hub.dbs[&RocksDbShard::Rpc].latest_sequence_number(), 2);
        let (row, hash, tx_hash) = large_event();
        // Only this subprocess is constrained. The initial two writes have
        // created the WAL. The remaining En and Et fit before the file limit.
        let status = Command::new("prlimit")
            .arg("--pid")
            .arg(std::process::id().to_string())
            .arg("--fsize=65536:65536")
            .status()
            .unwrap();
        assert!(status.success());
        fs::write("started", []).unwrap();
        archive.submit(&row);
        // SIGXFSZ ignored. DB::write returned an error for the oversized Eb.
        assert_eq!(archive.block_number(&hash.0), Some(256));
        assert_eq!(archive.transaction(&tx_hash.0).unwrap().index, 0);
        assert!(archive.block_reader().block(256).is_err());
        let length = nonempty_log_length(&root.join("data"));
        fs::write("returned", length.to_string()).unwrap();
    }

    fn nonempty_log_length(path: &std::path::Path) -> u64 {
        let lengths = fs::read_dir(path.join("Rpc"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|ext| ext == "log"))
            .map(|p| p.metadata().unwrap().len())
            .filter(|n| *n > 0)
            .collect::<Vec<_>>();
        assert_eq!(lengths.len(), 1);
        lengths[0]
    }

    #[test]
    fn prefix_survives_a_partial_final_wal_record() {
        let (repair, hash, tx_hash) = large_event();
        for ignore in [false, true] {
            let root =
                std::env::temp_dir().join(format!("archive115-{}-{ignore}", std::process::id()));
            fs::create_dir(&root).unwrap();
            let child = Command::new("sh")
                .args([
                    "-c",
                    r#"if [ "$1" = ignore ]; then trap "" XFSZ; else trap - XFSZ; fi
                       ulimit -c 0 && exec "$2" --exact interrupted::wal_child --nocapture"#,
                    "sh",
                    if ignore { "ignore" } else { "terminate" },
                ])
                .arg(std::env::current_exe().unwrap())
                .env(CHILD, "1")
                .current_dir(&root)
                .output()
                .unwrap();
            assert!(root.join("started").exists(), "{child:?}");
            if ignore {
                assert!(child.status.success(), "{child:?}");
            } else {
                assert_eq!(child.status.signal(), Some(25), "{child:?}");
            }
            assert_eq!(root.join("returned").exists(), ignore);
            let path = root.join("data");
            let length = nonempty_log_length(&path);
            if ignore {
                // On orderly close RocksDB may trim the failed fragment.
                let before_close = fs::read_to_string(root.join("returned")).unwrap();
                println!("EFBIG WAL before close {before_close} after close {length}");
                assert_eq!(before_close, "65536");
                assert!(length <= 65_536);
            } else {
                println!("SIGXFSZ WAL {length}");
                assert_eq!(length, 65_536);
            }
            let hub = OwnedHome::<false>::new(path.into_os_string().into_string().unwrap())
                .into_hub(Some(0));
            let archive = ArchiveIndex::new(&hub).unwrap();
            assert!(archive.block_reader().block(12).is_ok());
            assert_eq!(archive.block_number(&hash.0), Some(256));
            assert_eq!(
                archive.transaction(&tx_hash.0),
                Some(EvmTxLookup {
                    block_number: 256,
                    index: 0
                })
            );
            assert!(
                hub.dbs[&RocksDbShard::Rpc]
                    .get(*b"Eb\0\0\0\0\0\0\x01\0")
                    .unwrap()
                    .is_none()
            );
            archive.submit(&repair);
            let EvmBlockWire::Reth115(block) = archive.block_reader().block(256).unwrap().block;
            assert_eq!(block.hash(), hash);
            drop(archive);
            drop(hub);
            fs::remove_dir_all(root).unwrap();
        }
    }
}
