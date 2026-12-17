//! Node #115 end-to-end vectors for `quantity` (0x446bdd0 after account selection). The expected outcomes
//! come from interpreting the target bytes of 0x446bdd0 and everything it reaches
//! (`research/work-items/RE-010-node115-vault-capacity-e2e`, vector file shared with
//! `node115-vault-weight-update`). This crate treats native overflow diagnostics as boundaries (the native
//! reporter returns and saturates), and valid address tables as a premise. So: a case whose first native
//! event is a diagnostic must stop at that row and stage; cases with a base or reserve table failure are
//! skipped; every other case must match the native value or stop exactly.

use std::collections::BTreeMap;

use node115_quantity_source::{quantity, Account, Context, Position, Stage, Stop};

const VECTORS: &str = include_str!("../../node115-vault-weight-update/tests/capacity_vectors.tsv");
const CASES: usize = 640;

struct Tokens<'a>(std::str::SplitWhitespace<'a>);

impl<'a> Tokens<'a> {
    fn word(&mut self) -> &'a str {
        self.0.next().expect("truncated vector")
    }

    fn tag(&mut self, want: &str) {
        assert_eq!(self.word(), want);
    }

    fn num<T: std::str::FromStr>(&mut self) -> T
    where
        T::Err: std::fmt::Debug,
    {
        self.word().parse().expect("number")
    }

    fn address(&mut self) -> [u8; 20] {
        let text = self.word();
        let bytes: Vec<u8> = (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
            .collect();
        bytes.try_into().expect("20-byte address")
    }

    fn skip_table(&mut self) {
        self.tag("X");
        let count: usize = self.num();
        if count > 0 {
            self.word();
            for _ in 0..count {
                self.word();
            }
        }
    }
}

/// First native event that this crate turns into a stop, if any.
fn diagnostic_stop(text: &str) -> Option<Stop> {
    let first = text.split(',').next().filter(|t| *t != "-")?;
    let row = first[1..].parse().ok();
    let stage = match &first[..1] {
        "S" => Stage::NetOverflow,
        "R" => Stage::RequirementOverflow,
        "M" => Stage::MagnitudeOverflow,
        "D" => Stage::DifferenceOverflow,
        other => panic!("diagnostic {other}"),
    };
    Some(Stop { row, stage })
}

enum Expected {
    Skip,
    Native(Result<u64, Stop>),
}

fn parse(line: &str) -> (String, Context, [u8; 20], Expected) {
    let mut t = Tokens(line.split_whitespace());
    let name = t.word().to_string();
    let key = t.address();
    t.word();
    let cap = t.num();
    t.tag("B");
    t.word();
    t.word();
    let count: usize = t.num();
    let mut accounts = BTreeMap::new();
    for _ in 0..count {
        let address = t.address();
        let base = t.num();
        assert!(matches!(t.word(), "R" | "T"));
        let rows: usize = t.num();
        let positions = (0..rows)
            .map(|_| {
                let key = t.num();
                let word0: u64 = t.num();
                let _offset: u64 = t.num();
                let multiplier: u64 = t.num();
                Position {
                    key,
                    tag: word0 as u32,
                    divisor: (word0 >> 32) as u32,
                    size: multiplier as i64,
                }
            })
            .collect();
        accounts.insert(address, Account { base, positions });
    }
    t.skip_table();
    t.tag("P");
    let count: usize = t.num();
    let oracles = (0..count).map(|_| t.num::<u64>() as i64).collect();
    t.tag("V");
    t.word();
    t.word();
    let count: usize = t.num();
    let reserves = (0..count).map(|_| (t.address(), t.num())).collect();
    t.skip_table();
    t.tag("=");
    let fields: Vec<&str> = t.0.collect();
    let diag = fields[fields.len() - 2];
    let stop = |row: Option<usize>, stage| Err(Stop { row, stage });
    let row = |i: usize| fields[i].parse::<usize>().ok();
    let native = match fields[0] {
        "map1" | "map3" => Expected::Skip,
        _ if diagnostic_stop(diag).is_some() => Expected::Native(Err(diagnostic_stop(diag).unwrap())),
        "ret" => Expected::Native(Ok(fields[1].parse().unwrap())),
        "unwrap" => Expected::Native(stop(None, Stage::RequirementSignedRange)),
        "bounds" => Expected::Native(stop(row(1), Stage::OracleIndex)),
        "product" if fields[2] == "N" => Expected::Native(stop(row(1), Stage::NegativeOracle)),
        "product" => Expected::Native(stop(row(1), Stage::ProductOverflow)),
        "zero" => Expected::Native(stop(row(1), Stage::ZeroDivisor)),
        other => panic!("{name}: outcome {other}"),
    };
    let context = Context { accounts, reserves, oracles, cap };
    (name, context, key, native)
}

#[test]
fn quantity_matches_node115_0x446bdd0_vectors() {
    let lines: Vec<&str> = VECTORS.lines().filter(|l| !l.starts_with('#')).collect();
    assert_eq!(lines.len(), CASES);
    let mut counts = BTreeMap::new();
    for line in lines {
        let (name, context, key, expected) = parse(line);
        let kind = match expected {
            Expected::Skip => "premise: table failure",
            Expected::Native(want) => {
                let got = quantity(&context, key);
                assert_eq!(got, want, "case {name}");
                let native_returned = line.contains(" = ret ");
                match want {
                    Ok(_) => "value",
                    Err(Stop {
                        stage:
                            Stage::NetOverflow
                            | Stage::RequirementOverflow
                            | Stage::MagnitudeOverflow
                            | Stage::DifferenceOverflow,
                        ..
                    }) if native_returned => "diagnostic boundary; native returned a value",
                    Err(Stop {
                        stage:
                            Stage::NetOverflow
                            | Stage::RequirementOverflow
                            | Stage::MagnitudeOverflow
                            | Stage::DifferenceOverflow,
                        ..
                    }) => "diagnostic boundary; native stopped later",
                    Err(_) => "native stop",
                }
            }
        };
        *counts.entry(kind).or_insert(0) += 1;
    }
    assert_eq!(counts, BTreeMap::from(EXPECTED_COUNTS));
}

const EXPECTED_COUNTS: [(&str, usize); 5] = [
    ("diagnostic boundary; native returned a value", 71),
    ("diagnostic boundary; native stopped later", 76),
    ("native stop", 97),
    ("premise: table failure", 70),
    ("value", 326),
];
