// MIT. Compare the repository's semantic decoder. No native layout assumptions in Rust.
use bincode_fork::abci::{AbciStreamGreeting as Reply, GreetingHash};
use bincode_fork::{
    AllowedEnumVariants, Decode, DecodeError as E, DecoderImpl, SliceReader, standard,
};
use std::io::{self, BufRead};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn describe(result: Result<Reply, E>) -> String {
    match result {
        Ok(Reply::Kind0 { blob, at_98, hash }) => {
            let GreetingHash::Fixed(rows) = *hash else {
                panic!("unexpected nested variant")
            };
            let mut value = format!("fixed/{at_98}/{}/", hex(&blob));
            for row in rows.iter() {
                value += &hex(&row.bytes);
                for field in row.fields {
                    value += &hex(&field.to_le_bytes());
                }
            }
            value
        }
        Ok(Reply::Kind1 { at_18, at_8, at_10 }) => format!("triple/{at_18}/{at_8}/{at_10}"),
        Err(E::UnexpectedEnd { additional }) => format!("short/{additional}"),
        Err(E::InvalidBytesLength) => "length".into(),
        Err(E::LimitExceeded) => "limit".into(),
        Err(E::InvalidIntegerType { expected, found }) => {
            format!("integer/{}/{}", expected as u8, found as u8)
        }
        Err(E::UnexpectedVariant {
            type_name,
            allowed: AllowedEnumVariants::Range { min, max },
            found,
        }) => format!("variant/{type_name}/{found}/{min}/{max}"),
        other => panic!("unhandled {other:?}"),
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (limit, raw) = line.split_once(' ').unwrap();
        let wire: Vec<_> = (0..raw.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).unwrap())
            .collect();
        let cfg = standard().with_limit_bytes(limit.parse().unwrap());
        let mut d = DecoderImpl::new(SliceReader::new(&wire), cfg);
        let value = describe(Reply::decode(&mut d));
        println!(
            "{} {} {value}",
            wire.len() - d.reader().remaining().len(),
            d.bytes_read()
        );
    }
}
