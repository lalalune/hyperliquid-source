// Stand-in from the stock-rmp Pc packet, compiled on the analysis host.
use pc_types::Pc;
use serde::Serialize;
use std::io::{self, BufRead};
use std::num::NonZeroU64;

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let fields: Vec<_> = line.split_whitespace().collect();
        let [p, pp, c] = fields.as_slice() else { panic!("expected three fields") };
        let row = Pc {
            p: NonZeroU64::new(p.parse().unwrap()),
            pp: NonZeroU64::new(pp.parse().unwrap()),
            c: if *c == "-" { None } else { Some(c.parse().unwrap()) },
        };
        let mut serializer = rmp_serde::Serializer::new(Vec::new());
        row.serialize(&mut serializer).unwrap();
        let compact = serializer.into_inner();
        let named = deps_pc::one_buffered(&row).unwrap();
        assert_eq!(compact, rmp_serde::to_vec(&row).unwrap());
        assert_eq!(named, deps_pc::one_named(&row).unwrap());
        println!("{} {}", as_hex(&compact), as_hex(&named));
    }
}

fn as_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
