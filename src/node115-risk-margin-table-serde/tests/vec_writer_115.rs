// SPDX-License-Identifier: MIT
//! The same field boundaries and wire bytes as the three #115 Vec writers.
use node115_risk_margin_table_serde::{L1Map, MarginTable, MarginTier};
use rmp_serde::{encode::Error, Serializer};
use serde::Serialize;
use std::collections::VecDeque;
use std::io::{self, Write};
use std::num::NonZeroU8;

const CASES: &str =
    include_str!("../../../research/work-items/RE-007-i3916-writer-cleanup-115/cases.tsv");

fn bytes(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn write<W: Write>(out: W, table: &MarginTable, named: bool) -> Result<W, Error> {
    let mut serializer = Serializer::new(out);
    if named {
        let mut map = serializer.with_struct_map();
        table.serialize(&mut map)?;
        Ok(map.into_inner())
    } else {
        table.serialize(&mut serializer)?;
        Ok(serializer.into_inner())
    }
}

// An owned Vec cannot return an I/O error. Stop a fallible sink at the
// byte offset just before each value to check propagation in that specialization.
struct Stop {
    data: Vec<u8>,
    limit: usize,
    failed: bool,
}

impl Write for Stop {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        assert!(!self.failed, "resumed writing after rejection");
        let n = bytes.len().min(self.limit - self.data.len());
        if n == 0 && !bytes.is_empty() {
            self.failed = true;
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.data.extend_from_slice(&bytes[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn check(table: &MarginTable, named: bool, wire: &[u8], ends: [usize; 3]) {
    let initial = table.clone();
    for cap in [0, 8192] {
        let buf = write(Vec::with_capacity(cap), table, named).unwrap();
        assert_eq!(buf, wire);
        assert_eq!(table, &initial);
    }
    for limit in ends {
        let mut sink = Stop {
            data: Vec::new(),
            limit,
            failed: false,
        };
        assert!(matches!(
            write(&mut sink, table, named),
            Err(Error::InvalidValueWrite(_))
        ));
        assert!(sink.failed);
        assert_eq!(sink.data, wire[..limit]);
        assert_eq!(table, &initial);
    }
}

#[test]
fn complete_writes_and_stops_before_each_value() {
    let mut count = 0;
    for line in CASES.lines().skip(1) {
        let fields: [&str; 8] = line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let [tiers, mode, text, token, description, sequence, collateral, data] = fields;
        let named = match mode {
            "0" => false,
            "1" => true,
            _ => panic!("mode"),
        };
        let ends = [description, sequence, collateral].map(|s| s.parse().unwrap());
        let wire = bytes(data);
        assert!(ends[0] < ends[1] && ends[1] < ends[2] && ends[2] < wire.len());
        let values: Vec<[u64; 3]> = tiers
            .split(',')
            .filter(|_| !tiers.is_empty())
            .map(|row| {
                row.split(':')
                    .map(|s| s.parse().unwrap())
                    .collect::<Vec<_>>()
                    .try_into()
                    .unwrap()
            })
            .collect();
        let rows: Vec<_> = values
            .iter()
            .enumerate()
            .map(|(j, &[key, leverage, deduction])| {
                (
                    key,
                    MarginTier {
                        upper_bound: values.get(j + 1).map(|r| r[0]),
                        maintenance_deduction: deduction,
                        max_leverage: NonZeroU8::new(leverage.try_into().unwrap()).unwrap(),
                    },
                )
            })
            .collect();
        let mut wrapped = VecDeque::with_capacity(rows.len() + 2);
        if let Some((first, rest)) = rows.split_first() {
            wrapped.push_front(*first);
            wrapped.extend(rest.iter().copied());
        }
        if rows.len() > 1 {
            assert!(!wrapped.as_slices().1.is_empty());
        }
        for tiers in [
            L1Map::Small(VecDeque::from(rows.clone())),
            L1Map::Small(wrapped),
            L1Map::Large(rows.iter().copied().collect()),
        ] {
            let table = MarginTable {
                description: String::from_utf8(bytes(text)).unwrap(),
                tiers,
                collateral_token: token.parse().unwrap(),
            };
            check(&table, named, &wire, ends);
            count += 1;
        }
    }
    assert_eq!(count, 54);
}
