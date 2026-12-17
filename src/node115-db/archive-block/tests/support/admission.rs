// Synthetic MessagePack for a block with no optional trailing header fields
// except base fee and withdrawals root. The expected hash uses explicit RLP.
use alloy_consensus::{EMPTY_OMMER_ROOT_HASH, EMPTY_ROOT_HASH};
use alloy_primitives::{B256, keccak256};

fn binary(output: &mut Vec<u8>, data: &[u8]) {
    if data.len() < 256 {
        output.extend([0xc4, data.len() as u8]);
    } else {
        assert_eq!(data.len(), 256);
        output.extend([0xc5, 1, 0]);
    }
    output.extend(data);
}

pub fn empty_archive(number: u8) -> Vec<u8> {
    assert!(number < 128);
    let state = if number == 0 {
        EMPTY_ROOT_HASH
    } else {
        B256::ZERO
    };
    let mut header = vec![0xdc, 0, 23];
    let mut rlp = Vec::new();
    for field in [
        &[0u8; 32][..],
        EMPTY_OMMER_ROOT_HASH.as_slice(),
        &[0; 20],
        state.as_slice(),
        EMPTY_ROOT_HASH.as_slice(),
        EMPTY_ROOT_HASH.as_slice(),
        &[0; 256],
    ] {
        binary(&mut header, field);
        if field.len() == 256 {
            rlp.extend([0xb9, 1, 0]);
        } else {
            rlp.push(0x80 + field.len() as u8);
        }
        rlp.extend(field);
    }
    binary(&mut header, &[0; 32]);
    rlp.push(0x80);
    for n in [number, 0, 0, 0] {
        binary(&mut header, &u64::from(n).to_be_bytes());
        rlp.push(if n == 0 { 0x80 } else { n });
    }
    binary(&mut header, &[]);
    binary(&mut header, &[0; 32]);
    binary(&mut header, &[0; 8]);
    rlp.extend([0x80, 0xa0]);
    rlp.extend([0; 32]);
    rlp.push(0x88);
    rlp.extend([0; 8]);
    if number == 0 {
        binary(&mut header, &[0; 8]);
        binary(&mut header, EMPTY_ROOT_HASH.as_slice());
        header.extend([0xc0; 6]);
        rlp.extend([0x80, 0xa0]);
        rlp.extend(EMPTY_ROOT_HASH);
    } else {
        header.extend([0xc0; 8]);
    }
    let mut block = vec![0xf9];
    block.extend((rlp.len() as u16).to_be_bytes());
    block.extend(rlp);
    let mut out = b"\x95\x81\xa7Reth115\x92\x92".to_vec();
    binary(&mut out, keccak256(block).as_slice());
    out.extend(header);
    out.extend([0x93, 0x90, 0x90, 0xc0, 0x90, 0x90, 0x80, 0xc0]);
    out
}
