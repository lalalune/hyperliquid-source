use node115_db::contract_value::{ContractKind, ContractReadError, decode_contract_bin};
use node115_db::rocks_db::{PersistentShardKvStore, RocksDbShard};
use std::path::PathBuf;

struct Directory(PathBuf);
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn persisted_contract_point_lookups_match_the_upstream_pinned_reader() {
    let path = std::env::temp_dir().join(format!("node115-contract-bin-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    let dir = Directory(path);
    let mut evm = PersistentShardKvStore::open(&dir.0, RocksDbShard::EvmState).unwrap();
    let observed = include_str!(
        "../../../research/work-items/RE-009-node115-contract-point-value/expected.txt"
    );
    for line in observed.lines() {
        let (key, val) = line.split_once(' ').unwrap();
        if val != "missing" {
            evm.put("default", from_hex(key), from_hex(val)).unwrap();
        }
    }
    let decoy = [b"Ec".as_slice(), &[5; 32]].concat();
    let err = evm.put("EvmStateContracts", decoy, vec![0xc4, 0]).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    evm.put("default", [b"Ea".as_slice(), &[5; 32]].concat(), vec![0xc4, 0]).unwrap();
    drop(evm);
    let evm = PersistentShardKvStore::open(&dir.0, RocksDbShard::EvmState).unwrap();
    assert_eq!(
        evm.read_contract_bin(&[1; 32]).unwrap().unwrap().kind,
        ContractKind::Empty
    );
    let legacy = evm.read_contract_bin(&[2; 32]).unwrap().unwrap();
    assert_eq!(
        (legacy.kind, legacy.original),
        (ContractKind::Legacy, &[0x60, 0][..])
    );
    let encoded = evm.read_contract_bin(&[3; 32]).unwrap().unwrap();
    assert_eq!(
        encoded.kind,
        ContractKind::Delegation(&core::array::from_fn(|i| i as u8))
    );
    assert_eq!(encoded.original.len(), 23);
    assert_eq!(
        evm.read_contract_bin(&[4; 32]),
        Err(ContractReadError::InvalidDesignatorLength)
    );
    assert_eq!(evm.read_contract_bin(&[5; 32]), Ok(None));
    let other = PersistentShardKvStore::open(&dir.0, RocksDbShard::Exchange).unwrap();
    assert_eq!(
        other.read_contract_bin(&[1; 32]),
        Err(ContractReadError::WrongShard)
    );
}

#[test]
fn distinguishes_invalid_designators_from_short_or_unsupported_frames() {
    use ContractReadError::*;
    for short in [
        &[][..],
        &[0xc4],
        &[0xc5, 1],
        &[0xc6, 0, 0, 0],
        &[0xc4, 2, 3],
        &[0xc6, 255, 255, 255, 255],
    ] {
        assert_eq!(decode_contract_bin(short), Err(Truncated));
    }
    assert_eq!(
        decode_contract_bin(&[0x90]),
        Err(OutsideBinaryMarkerScope(0x90))
    );
    let mut wrong = vec![0xc4, 23, 0xef, 1, 1];
    wrong.extend([7; 20]);
    assert_eq!(decode_contract_bin(&wrong), Err(InvalidDesignatorVersion));
    assert_eq!(
        decode_contract_bin(&[0xc4, 1, 0xef, 0xff])
            .unwrap()
            .original,
        &[0xef]
    );
    assert_eq!(
        decode_contract_bin(&[0xc4, 2, 0xef, 2]).unwrap().kind,
        ContractKind::Legacy
    );
}
