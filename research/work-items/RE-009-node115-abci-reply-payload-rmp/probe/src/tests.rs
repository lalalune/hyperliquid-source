// Constructed examples using the canonical modes, #115 jump-table labels
// and selected nested field contracts. No captured input or node execution.
use crate::{buffered, envelope::Response, exchange::*, reply::*};
use serde::Serialize;
use std::io::{self, Write};

fn named<T: Serialize>(value: &T) -> Vec<u8> {
    let mut ser = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    value.serialize(&mut ser).unwrap();
    ser.into_inner()
}

// The fixstr tags are 4..18 bytes. Data is already a full MessagePack value.
fn payload(value: Inner, label: &[u8], array_data: &[u8], map_data: &[u8]) {
    let header = [0xa0 | label.len() as u8];
    let array = [b"\x92".as_slice(), &header, label, array_data].concat();
    let map = [
        b"\x82\xa4type".as_slice(),
        &header,
        label,
        b"\xa4data",
        map_data,
    ]
    .concat();
    assert_eq!(buffered(&value).unwrap(), array);
    assert_eq!(rmp_serde::to_vec(&value).unwrap(), array);
    assert_eq!(named(&value), map);
    assert_eq!(rmp_serde::to_vec_named(&value).unwrap(), map);
}

#[test]
fn default_and_outer_error_have_no_data() {
    assert_eq!(buffered(&Inner::Default).unwrap(), b"\x91\xa7default");
    assert_eq!(named(&Inner::Default), b"\x81\xa4type\xa7default");
    assert_eq!(
        rmp_serde::to_vec(&Response::Ok(Inner::Default)).unwrap(),
        b"\x92\xa2ok\x91\xa7default"
    );
    let denied = Response::Err("no".into());
    assert_eq!(buffered(&denied).unwrap(), b"\x92\xa3err\xa2no");
    assert_eq!(named(&denied), b"\x82\xa6status\xa3err\xa8response\xa2no");
}

#[test]
fn sequence_and_status_fields() {
    payload(
        Inner::Order(OrderData {
            statuses: vec![OrderStatus::WaitingForFill],
        }),
        b"order",
        b"\x91\x91\xaewaitingForFill",
        b"\x81\xa8statuses\x91\xaewaitingForFill",
    );
    payload(
        Inner::Cancel(CancelData {
            statuses: vec![CancelStatus::Success],
        }),
        b"cancel",
        b"\x91\x91\xa7success",
        b"\x81\xa8statuses\x91\xa7success",
    );
    payload(
        Inner::TwapOrder(TwapOrder {
            status: TwapStatus::Running { twap_id: 42 },
        }),
        b"twapOrder",
        b"\x91\x81\xa7running\x91\x2a",
        b"\x81\xa6status\x81\xa7running\x81\xa6twapId\x2a",
    );
    payload(
        Inner::TwapCancel(TwapCancel {
            status: CancelStatus::Error("x".into()),
        }),
        b"twapCancel",
        b"\x91\x81\xa5error\xa1x",
        b"\x81\xa6status\x81\xa5error\xa1x",
    );
    payload(
        Inner::TrailingStop(TrailingStop { oid: 10 }),
        b"trailingStop",
        b"\x91\x0a",
        b"\x81\xa3oid\x0a",
    );
    payload(
        Inner::Liquidation(vec![1, 256]),
        b"liquidation",
        b"\x92\x01\xcd\x01\x00",
        b"\x92\x01\xcd\x01\x00",
    );
    payload(Inner::SetGlobal(vec![]), b"setGlobal", b"\x90", b"\x90");
    let strings = [
        b"\x92\xbf".as_slice(),
        &[b'x'; 31],
        b"\xd9\x20",
        &[b'y'; 32],
    ]
    .concat();
    payload(
        Inner::SetGlobal(vec!["x".repeat(31), "y".repeat(32)]),
        b"setGlobal",
        &strings,
        &strings,
    );
}

#[test]
fn hex_values_keep_leading_zeroes_and_case() {
    let mut address = [0u8; 20];
    address[19] = 0xab;
    let value = [b"\xd9\x2a0x".as_slice(), &[b'0'; 38], b"ab"].concat();
    payload(
        Inner::CreateVault(H160(address)),
        b"createVault",
        &value,
        &value,
    );
    payload(
        Inner::CreateSubAccount(Address(H160(address))),
        b"createSubAccount",
        &value,
        &value,
    );
    let expected = [b"\xd9\x420x".as_slice(), &[b'f'; 64]].concat();
    payload(
        Inner::GovernanceProposal(H256([0xff; 32])),
        b"governanceProposal",
        &expected,
        &expected,
    );
}

#[test]
fn unsigned_widths_shared_by_token_and_spot() {
    for (value, raw) in [
        (0, b"\x00".as_slice()),
        (127, b"\x7f"),
        (128, b"\xcc\x80"),
        (255, b"\xcc\xff"),
        (256, b"\xcd\x01\x00"),
        (65535, b"\xcd\xff\xff"),
        (65536, b"\xce\x00\x01\x00\x00"),
        (u32::MAX as u64, b"\xce\xff\xff\xff\xff"),
        (1 << 32, b"\xcf\x00\x00\x00\x01\x00\x00\x00\x00"),
        (u64::MAX, b"\xcf\xff\xff\xff\xff\xff\xff\xff\xff"),
    ] {
        payload(Inner::Token(value), b"token", raw, raw);
        payload(Inner::Spot(value), b"spot", raw, raw);
    }
}

#[test]
fn boolean_and_delayed_word_order() {
    payload(
        Inner::ValidatorVote(false),
        b"validatorVote",
        b"\xc2",
        b"\xc2",
    );
    payload(
        Inner::ValidatorVote(true),
        b"validatorVote",
        b"\xc3",
        b"\xc3",
    );
    let reply = || {
        Inner::Delayed(Delayed {
            delayed_until: 7,
            id: Id {
                height: 8,
                tx_index: 9,
            },
        })
    };
    payload(
        reply(),
        b"delayed",
        b"\x92\x07\x92\x08\x09",
        b"\x82\xacdelayedUntil\x07\xa2id\x82\xa6height\x08\xa8tx_index\x09",
    );
    assert_eq!(
        buffered(&Response::Ok(reply())).unwrap(),
        b"\x92\xa2ok\x92\xa7delayed\x92\x07\x92\x08\x09"
    );
}

struct Limited(Vec<u8>, usize);
impl Write for Limited {
    fn write(&mut self, part: &[u8]) -> io::Result<usize> {
        let n = self.1.min(part.len());
        if n == 0 {
            return Err(io::Error::other("injected"));
        }
        self.0.extend_from_slice(&part[..n]);
        self.1 -= n;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn failures_stop_at_the_first_unwritable_byte() {
    // Use a third, test-only writer to force errors without allocator failure.
    let value = Inner::ValidatorVote(true);
    let expected = b"\x82\xa4type\xadvalidatorVote\xa4data\xc3";
    for limit in 0..=expected.len() {
        let mut out = Limited(Vec::new(), limit);
        let result = value.serialize(&mut rmp_serde::Serializer::new(&mut out).with_struct_map());
        assert_eq!(result.is_ok(), limit == expected.len());
        assert_eq!(out.0, expected[..limit]);
    }
}
