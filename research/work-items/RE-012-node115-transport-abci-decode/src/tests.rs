use super::*;
use abci::{GreetingHash, Maps, SignatureMap};
use bincode_fork::{Decode, DecoderImpl as Fork, SliceReader as ForkReader, standard};
use net_utils::stream_protocols::{
    AbciStreamGreeting as Reference, GreetingHash as ReferenceHash, WireSignature,
};
use std::collections::BTreeMap;

type Rows = Vec<([u8; 20], WireSignature)>;

/// Compares a decoded map with its rows on the wire. The last of equal keys wins.
fn same_map(map: &SignatureMap, wire: Rows) {
    let expected: BTreeMap<_, _> = wire.into_iter().collect();
    match map {
        SignatureMap::Small(rows) => {
            assert!(expected.len() <= 64);
            assert!(rows.iter().map(|(k, v)| (k, v)).eq(&expected));
        }
        SignatureMap::Tree(rows) => {
            assert!(expected.len() > 64);
            assert_eq!(rows, &expected);
        }
    }
}

fn same(found: AbciStream, expected: Reference) {
    match (found, expected) {
        (
            AbciStream::Kind0 { blob, height, hash },
            Reference::Kind0 { blob: b, height: h, hash: wire },
        ) => {
            assert_eq!((blob, height), (b.0, h));
            match (hash, *wire) {
                (
                    GreetingHash::Signatures { first, left, right, last },
                    ReferenceHash::Signatures { first: f, left: l, right: r, last: e },
                ) => assert_eq!((first, left, right, last), (f, l, r, e)),
                (
                    GreetingHash::Maps(Maps { first, left, right, last }),
                    ReferenceHash::Maps { first: f, left: l, right: r, last: e },
                ) => {
                    assert_eq!((first, last), (f, e));
                    same_map(&left, l);
                    same_map(&right, r);
                }
                (GreetingHash::Fixed(a), ReferenceHash::Fixed(b)) => assert_eq!(a, b),
                other => panic!("{other:?}"),
            }
        }
        (AbciStream::Kind1(a), Reference::Kind1 { field0, field1, field2 }) => {
            assert_eq!(a, [field0, field1, field2]);
        }
        (AbciStream::Kind2, Reference::Kind2)
        | (AbciStream::Kind3, Reference::Kind3)
        | (AbciStream::Kind4, Reference::Kind4)
        | (AbciStream::Kind5, Reference::Kind5) => {}
        other => panic!("{other:?}"),
    }
}

/// Returns whether the bytes decoded.
fn check(wire: &[u8], limit: usize, blocking: bool) -> bool {
    let config = standard().with_limit_bytes(limit as u64);
    let expected = Reference::decode(&mut Fork::new(ForkReader::new(wire), config));
    match (limited_decode::<AbciStream>(wire, limit, blocking, "abci greeting"), expected) {
        (Ok(found), Ok(expected)) => {
            same(found, expected);
            true
        }
        (Err(found), Err(expected)) => {
            assert_eq!(found, expected, "length {} limit {limit}", wire.len());
            false
        }
        (found, expected) => panic!("{found:?} {expected:?}"),
    }
}

/// Each signature has eight varint limbs, the first of three bytes, and one byte.
fn rows(count: u8, keys: u8) -> Vec<u8> {
    let mut out = vec![count];
    for i in 0..count {
        out.extend([i % keys; 20]);
        out.extend([251, i, 1]);
        out.extend([i; 8]);
    }
    out
}

fn cases(blocking: bool) {
    let head = |hash: u8| [&[0, 3, 7, 8, 9, 5, hash][..], &[1; 32]].concat();
    let signatures = [head(0), vec![1], vec![4; 9], vec![2], vec![5; 18], vec![2; 32]].concat();
    let small = [head(1), rows(3, 2), rows(0, 1), vec![2; 32]].concat();
    let edge = [head(1), rows(64, 64), rows(65, 65), vec![2; 32]].concat();
    let mut fixed = vec![0, 0, 5, 2];
    for part in 0..3 {
        fixed.extend([part, part + 1]);
        fixed.extend([part; 2048]);
    }
    for wire in [&signatures, &small, &edge, &fixed] {
        assert!(check(wire, 1 << 20, blocking));
        let step = wire.len() / 97 + 1;
        for end in (0..wire.len()).step_by(step) {
            assert!(!check(&wire[..end], 1 << 20, blocking));
        }
        for limit in (0..wire.len() * 2).step_by(step) {
            check(wire, limit, blocking);
        }
    }
    let short: [&[u8]; 10] = [
        &[1, 1, 2, 3], &[1, 251, 1, 0, 2, 3, 99], &[2], &[3], &[4], &[5, 5], &[6], &[0, 0, 5, 3],
        &[253], &[255],
    ];
    for wire in short {
        for end in 0..=wire.len() {
            for limit in 0..40 {
                check(&wire[..end], limit, blocking);
            }
        }
    }
}

#[test]
fn direct_matches_net_utils() {
    cases(false);
}

#[test]
fn blocking_outside_a_runtime_matches() {
    cases(true);
}

#[test]
fn blocking_on_a_worker_matches() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async { tokio::spawn(async { cases(true) }).await.unwrap() });
}

/// 0x26b1a50 frees 72-byte signatures, 0x1830 bytes of fixed parts and, through
/// 0x26b7430, two maps 32 bytes apart with 96-byte rows.
#[test]
fn layout() {
    assert_eq!(size_of::<WireSignature>(), 72);
    assert_eq!(size_of::<[net_utils::stream_protocols::GreetingFixedPart; 3]>(), 0x1830);
    assert_eq!(size_of::<([u8; 20], WireSignature)>(), 96);
    assert_eq!(size_of::<SignatureMap>(), 32);
    assert_eq!(size_of::<AbciStream>(), 160);
    assert_eq!(size_of::<Result<AbciStream, DecodeError>>(), 160);
}
