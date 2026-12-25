// SPDX-License-Identifier: MIT
//! Synthetic inputs for the eight-byte amount and one-byte leverage fields.
//! Use the same public table type as the Vec writer, with no live state.

use node115_risk_margin_table_serde::{
    L1Map, L1MapIntoIter, MarginTable, MarginTableSerde, MarginTier, MarginTierSerde,
};
use rmp::encode::ValueWriteError;
use rmp_serde::{encode::Error, Serializer};
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Write};
use std::num::NonZeroU8;

fn build_table(tree: bool) -> MarginTable {
    let rows = [
        (
            1,
            MarginTier {
                upper_bound: Some(256),
                max_leverage: NonZeroU8::new(255).unwrap(),
                maintenance_deduction: 127,
            },
        ),
        (
            256,
            MarginTier {
                upper_bound: None,
                max_leverage: NonZeroU8::new(1).unwrap(),
                maintenance_deduction: u64::MAX,
            },
        ),
    ];
    MarginTable {
        description: "t".into(),
        tiers: if tree {
            L1Map::Large(BTreeMap::from_iter(rows.into_iter().rev()))
        } else {
            L1Map::Small(VecDeque::from(rows))
        },
        collateral_token: 128,
    }
}

fn write_table<W: Write>(out: W, table: &MarginTable, named: bool) -> Result<W, Error> {
    let serializer = Serializer::new(out);
    if named {
        let mut writer = serializer.with_struct_map();
        table.serialize(&mut writer)?;
        Ok(writer.into_inner())
    } else {
        let mut writer = serializer;
        table.serialize(&mut writer)?;
        Ok(writer.into_inner())
    }
}

// Marker and field order pinned to the table, sequence and tier FDEs.
// Hand-encoded integer widths exercise fixint, uint8, uint16 and uint64.
const POSITIONAL: &[u8] =
    b"\x93\xa1t\x92\x93\x01\xcc\xff\x7f\x93\xcd\x01\0\x01\xcf\xff\xff\xff\xff\xff\xff\xff\xff\xcc\x80";
const NAMED: &[u8] = b"\x83\xabdescription\xa1t\xacmargin_tiers\x92\
    \x83\xablower_bound\x01\xacmax_leverage\xcc\xff\xb5maintenance_deduction\x7f\
    \x83\xablower_bound\xcd\x01\0\xacmax_leverage\x01\xb5maintenance_deduction\xcf\xff\xff\xff\xff\xff\xff\xff\xff\
    \xb0collateral_token\xcc\x80";

#[test]
fn vec_writes_and_layout() {
    assert_eq!(std::mem::size_of::<MarginTable>(), 64);
    assert_eq!(std::mem::offset_of!(MarginTable, description), 0);
    assert_eq!(std::mem::offset_of!(MarginTable, tiers), 24);
    assert_eq!(std::mem::offset_of!(MarginTable, collateral_token), 56);
    assert_eq!(std::mem::size_of::<L1MapIntoIter<u64, MarginTier>>(), 72);
    assert_eq!(std::mem::size_of::<(u64, MarginTier)>(), 40);
    assert_eq!(std::mem::size_of::<MarginTier>(), 32);
    assert_eq!(std::mem::offset_of!(MarginTier, maintenance_deduction), 16);
    assert_eq!(std::mem::offset_of!(MarginTier, max_leverage), 24);
    assert_eq!(std::mem::size_of::<MarginTierSerde>(), 24);
    assert_eq!(std::mem::offset_of!(MarginTierSerde, lower_bound), 0);
    assert_eq!(std::mem::offset_of!(MarginTierSerde, max_leverage), 16);
    assert_eq!(
        std::mem::offset_of!(MarginTierSerde, maintenance_deduction),
        8
    );
    for tree in [false, true] {
        let table = build_table(tree);
        for (named, expected) in [(false, POSITIONAL), (true, NAMED)] {
            for capacity in 0..=expected.len() {
                let out = Vec::<u8>::with_capacity(capacity);
                assert_eq!(write_table(out, &table, named).unwrap(), expected);
            }
            assert_eq!(table, build_table(tree));
        }
    }
}

#[test]
fn empty_and_string_length_boundary() {
    let mut table = build_table(false);
    table.tiers = L1Map::Large(BTreeMap::new());
    table.description.clear();
    table.collateral_token = 0;
    assert_eq!(
        write_table(Vec::new(), &table, false).unwrap(),
        b"\x93\xa0\x90\0"
    );
    assert_eq!(
        write_table(Vec::new(), &table, true).unwrap(),
        b"\x83\xabdescription\xa0\xacmargin_tiers\x90\xb0collateral_token\0"
    );
    for (len, header) in [(31, &[0xbf][..]), (32, &[0xd9, 32][..])] {
        table.description = "x".repeat(len);
        let mut expected = vec![0x93];
        expected.extend(header);
        expected.extend(table.description.as_bytes());
        expected.extend([0x90, 0]);
        assert_eq!(write_table(Vec::new(), &table, false).unwrap(), expected);
    }
}

// Vec<u8> itself cannot report a normal I/O fault. A distinct Write
// specialization of the same source exercises short writes and propagation.
#[derive(Debug)]
struct StopAfter {
    limit: usize,
    written: Vec<u8>,
    failed: bool,
}

impl Write for StopAfter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        assert!(!self.failed, "writer resumed after error");
        let n = bytes.len().min(self.limit - self.written.len());
        if n == 0 && !bytes.is_empty() {
            self.failed = true;
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.written.extend(&bytes[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn first_write_error_ends_serialization() {
    let table = build_table(true);
    for (named, expected) in [(false, POSITIONAL), (true, NAMED)] {
        for limit in 0..expected.len() {
            let mut out = StopAfter {
                limit,
                written: Vec::new(),
                failed: false,
            };
            let error = write_table(&mut out, &table, named).unwrap_err();
            let Error::InvalidValueWrite(write_error) = error else {
                panic!("{error:?}")
            };
            let (marker, io_error) = match write_error {
                ValueWriteError::InvalidMarkerWrite(e) => (true, e),
                ValueWriteError::InvalidDataWrite(e) => (false, e),
            };
            assert_eq!(io_error.kind(), io::ErrorKind::BrokenPipe);
            if !named {
                assert_eq!(
                    marker,
                    matches!(limit, 0 | 1 | 3 | 4 | 5 | 6 | 8 | 9 | 10 | 13 | 14 | 23)
                );
            }
            assert!(out.failed);
            assert_eq!(out.written, &expected[..limit]);
            assert_eq!(table, build_table(true));
        }
    }
}

#[test]
fn collect_wrapped_queue_and_multilevel_tree() {
    for n in [15u8, 16, 80] {
        let row = |i: u8| {
            (
                u64::from(i),
                MarginTier {
                    upper_bound: Some(u64::MAX - u64::from(i)),
                    maintenance_deduction: u64::from(127 - i),
                    max_leverage: NonZeroU8::new(i + 1).unwrap(),
                },
            )
        };
        let mut q = VecDeque::with_capacity(n.into());
        let mid = n / 2;
        q.extend((0..mid).map(row));
        q.extend((0..mid).map(row));
        q.drain(0..usize::from(mid));
        q.extend((mid..n).map(row));
        assert!(!q.as_slices().1.is_empty());
        let tree: BTreeMap<_, _> = (0..n).rev().map(row).collect();
        let mut expected = vec![0x93, 0xa0];
        if n < 16 {
            expected.push(0x90 + n);
        } else {
            expected.extend([0xdc, 0, n]);
        }
        for i in 0..n {
            expected.extend([0x93, i, i + 1, 127 - i]);
        }
        expected.push(0);
        for tiers in [L1Map::Small(q), L1Map::Large(tree)] {
            let table = MarginTable {
                description: String::new(),
                tiers,
                collateral_token: 0,
            };
            assert_eq!(write_table(Vec::new(), &table, false).unwrap(), expected);
            let wire = MarginTableSerde::from(table);
            assert_eq!(wire.margin_tiers.len(), usize::from(n));
            for (i, tier) in (0..n).zip(wire.margin_tiers) {
                assert_eq!(tier.lower_bound.get(), u64::from(i));
                assert_eq!(tier.maintenance_deduction.get(), u64::from(127 - i));
                assert_eq!(tier.max_leverage.get(), i + 1);
            }
        }
    }
}
