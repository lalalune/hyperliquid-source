#![forbid(unsafe_code)]
use alloy_consensus::{EMPTY_ROOT_HASH, Header};
use alloy_eips::eip4895::Withdrawal;
use alloy_primitives::{B256, hex};
use checked::{Error, SealedBlock, SealedHeader, admit};
use node115_archive_block::{
    EvmBlockWire,
    checked::{CheckedBlock, SignedTransaction},
    wire::{ArchiveRow, SealedBlockWire},
};
use std::mem::{align_of, offset_of, size_of};
use std::ptr::from_ref;

fn decode(data: &[u8]) -> SealedBlockWire {
    let EvmBlockWire::Reth115(wire) = ArchiveRow::decode(data).unwrap().block;
    wire
}

#[test]
fn result_and_record_layout() {
    assert_eq!(size_of::<SealedBlockWire>(), 0x368);
    assert_eq!(size_of::<SignedTransaction>(), 0x150);
    assert_eq!(size_of::<Withdrawal>(), 0x30);
    assert_eq!(offset_of!(Header, ommers_hash), 0x80);
    assert_eq!(offset_of!(Header, state_root), 0xa0);
    assert_eq!(offset_of!(Header, transactions_root), 0xc0);
    assert_eq!(offset_of!(Header, number), 0x220);
    assert_eq!(offset_of!(Header, withdrawals_root), 0x27c);
    assert_eq!(offset_of!(SealedHeader, hash), 0x300);
    assert_eq!(offset_of!(SealedBlock, body), 0x330);
    assert_eq!(size_of::<SealedBlock>(), 0x378);
    assert_eq!(size_of::<Error>(), 0x70);
    assert_eq!(align_of::<Error>(), 16);
    assert_eq!(size_of::<Result<SealedBlock, Error>>(), 0x380);
}

#[test]
fn admission_vectors() {
    // Prior #115 interpreter output is read as data. Run only the Rust rebuild.
    let path = std::env::var("CHECKED_VECTORS").unwrap();
    let input = std::fs::read_to_string(path).unwrap();
    let mut accepted = 0;
    let mut rejected = 0;
    for line in input.lines() {
        let fields: [&str; 6] = line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let [id, payload, verdict, number, hash, count] = fields;
        let data = hex::decode(payload).unwrap();
        let reference = CheckedBlock::try_from(decode(&data));
        let actual = admit(decode(&data));
        let base = from_ref(&actual).addr();
        match (verdict, &actual, reference) {
            ("ok", Ok(block), Ok(production)) => {
                assert_eq!(from_ref(block).addr() - base, 8);
                assert_eq!(block.header.value.number, number.parse::<u64>().unwrap());
                assert_eq!(block.header.hash(), hash.parse::<B256>().unwrap());
                assert_eq!(block.header.hash(), block.header.value.hash_slow());
                assert_eq!(
                    block.body.transactions.len(),
                    count.parse::<usize>().unwrap()
                );
                assert_eq!(&block.header.value, production.header());
                assert_eq!(&block.body, production.body());
                assert_eq!(block.header.hash(), production.hash());
                accepted += 1;
            }
            ("err", Err(error @ Error::EvmBlockHashMismatch), Err("EVM block hash mismatch")) => {
                assert_eq!(from_ref(error).addr() - base, 16);
                rejected += 1;
            }
            _ => panic!("verdict or error mismatch on {id}"),
        }
        println!("{id} {verdict}");
    }
    assert_eq!((accepted, rejected), (11, 12));
}

#[test]
fn high_number_and_both_hash_halves() {
    let path = std::env::var("CHECKED_VECTORS").unwrap();
    let input = std::fs::read_to_string(path).unwrap();
    let source = input
        .lines()
        .find(|s| s.starts_with("chk_nonzero_ok_none_w\t"))
        .unwrap();
    let data = hex::decode(source.split('\t').nth(1).unwrap()).unwrap();
    for number in [1_u64 << 32, 1 << 63, u64::MAX] {
        let prepare = || {
            let mut wire = decode(&data);
            wire.header.header.number = number;
            wire.header.hash = wire.header.header.hash_slow();
            wire
        };
        assert!(admit(prepare()).is_ok());
        let mut wire = prepare();
        wire.header.header.state_root = EMPTY_ROOT_HASH;
        wire.header.hash = wire.header.header.hash_slow();
        assert!(matches!(admit(wire), Err(Error::EvmBlockHashMismatch)));
        for index in [0, 15, 16, 31] {
            let mut wire = prepare();
            wire.header.hash[index] ^= 1;
            assert!(matches!(admit(wire), Err(Error::EvmBlockHashMismatch)));
        }
    }
}
