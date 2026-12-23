// MIT. Only independent Rust runs. Compare the cap field of complete Main
// records with archived observations, including bytes consumed on errors.
#![forbid(unsafe_code)]
use alt_state_decode::dex::{MainOrHip3, Perp};
use rmp::Marker;
use rmp_serde::decode::Error;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::io::{self, BufRead, Cursor};

#[derive(Deserialize, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Oid(u64);

fn outcome(value: Result<MainOrHip3, Error>) -> String {
    match value {
        Ok(MainOrHip3::Main {
            assets_at_open_interest_cap: set,
            ..
        }) => {
            let keys = set.iter().map(|Perp(n)| n.to_string()).collect::<Vec<_>>();
            format!("set={}", keys.join(","))
        }
        Err(Error::Syntax(text)) => format!("err6 {text}"),
        Err(Error::Utf8Error(e)) => format!(
            "err7 valid_up_to={} error_len={}",
            e.valid_up_to(),
            e.error_len().unwrap()
        ),
        Err(Error::TypeMismatch(Marker::Reserved)) => "err2 marker=c1".into(),
        Err(Error::TypeMismatch(Marker::FixArray(n))) => format!("err2 marker=90 n={n}"),
        _ => panic!("unexpected record or error"),
    }
}

fn main() {
    let mut count = 0;
    for line in io::stdin().lock().lines() {
        let row = line.unwrap();
        let fields: Vec<_> = row.split('\t').collect();
        assert_eq!(fields.len(), 4);
        let wire: Vec<_> = fields[1]
            .as_bytes()
            .chunks_exact(2)
            .map(|hex| u8::from_str_radix(std::str::from_utf8(hex).unwrap(), 16).unwrap())
            .collect();
        let got = outcome(rmp_serde::from_slice(&wire));
        let mut stream = rmp_serde::Deserializer::new(Cursor::new(&wire));
        assert_eq!(outcome(MainOrHip3::deserialize(&mut stream)), got);
        assert_eq!(
            stream.position(),
            fields[2].parse::<u64>().unwrap(),
            "{}",
            fields[0]
        );
        let expected = fields[3]
            .split_once(" guard=")
            .map_or(fields[3], |(_, rest)| rest.split_once(' ').unwrap().1);
        assert_eq!(got, expected, "{}", fields[0]);
        println!("{}\t{}\t{}", fields[0], stream.position(), got);
        count += 1;
    }
    assert_eq!(count, 18);

    // The two other reconstructions have the same element width. A nonempty
    // blob distinguishes all three results, unlike an ordinary array.
    for b in 0..=255u8 {
        let bin = [0xc4, 1, b];
        let old: BTreeSet<usize> = rmp_serde::from_slice(&bin).unwrap();
        assert_eq!(old, BTreeSet::from([usize::from(b)]));
        let oid = rmp_serde::from_slice::<BTreeSet<Oid>>(&bin).unwrap_err();
        let perp = rmp_serde::from_slice::<BTreeSet<Perp>>(&bin).err().unwrap();
        for (err, name) in [(oid, "Oid"), (perp, "Perp")] {
            let Error::Syntax(s) = err else { panic!() };
            assert_eq!(
                s,
                format!("invalid type: integer `{b}`, expected tuple struct {name}")
            );
        }
        let array = [0x91, 0xcc, b];
        let set: BTreeSet<Perp> = rmp_serde::from_slice(&array).unwrap();
        assert!(set == BTreeSet::from([Perp(usize::from(b))]));
    }
    println!("256 binary singletons: usize accepts, Oid and Perp reject with different names");
    println!("256 array singletons: Perp accepts");
}
